import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, mkdirSync, writeFileSync, symlinkSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { buildIntegratedAssurance } from '../scripts/integrated-constitutional-assurance.mjs';
import { encodeStorageCheckpoint } from '../scripts/storage-rollback-checkpoint.mjs';
import { inspectCrashRecovery } from '../scripts/crash-recovery-assurance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 238 preserves unresolved staging and refuses invalid or unanchored storage',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-crash-'));
  try{
    const authority=pair('CUSTODY'),witness=pair('CUSTODY'),transition=pair('TRANSITION');
    const registry=encodeExternalAnchorRegistry(1,[witness.entry,transition.entry]);
    const rd=sha(registry),rs=signature(registry,authority),zero='0'.repeat(64);
    const previous=encodeRevocationSnapshot(1,zero,rd,[]);
    const prior=sha(previous),next=encodeRevocationSnapshot(2,prior,rd,[]);
    const fp=transition.entry.fingerprint,report=buildIntegratedAssurance(root,[],0,zero,fp,[],[]);
    const encoded=encodeStorageCheckpoint(2,rd,sha(next),zero,report.digest,witness.entry.fingerprint);
    const pin=sha(encoded),sig=signature(encoded,witness);
    const check=(digest=pin)=>inspectCrashRecovery(encoded,digest,2,sig,root,[],0,zero,fp,[],[],
      previous,prior,next,signature(next,authority),registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
    const clean=check();
    assert.equal(clean.disposition,'NO_RECOGNIZED_STAGING');
    assert.equal(clean.authorization,'DENY');
    assert.equal(clean.crashDurability,'UNVERIFIED');
    const stage=join(root,'.palaco-spent-Ab1234');
    mkdirSync(stage);writeFileSync(join(stage,'marker'),'partial');
    const staged=check();
    assert.equal(staged.disposition,'MANUAL_REVIEW_REQUIRED');
    assert.equal(staged.staged.length,1);
    assert.equal(staged.recoveryExecution,'BLOCKED');
    assert.equal(check().digest,staged.digest);
    assert.ok(existsSync(join(stage,'marker')));
    assert.throws(()=>check(zero),/anchor mismatch/);
    const invalid=join(root,'.palaco-quarantine-Zz1234');
    symlinkSync(stage,invalid,'dir');
    assert.throws(()=>check(),/staging type/);
    rmSync(invalid);
    const malformed=join(root,'.palaco-full-state-invalid-name');
    mkdirSync(malformed);
    assert.throws(()=>check(),/staging name/);
    rmSync(malformed,{recursive:true});
    writeFileSync(join(root,'a'.repeat(64)+'.spent'),'unexpected');
    assert.throws(()=>check(),/inventory mismatch/);
    assert.ok(existsSync(join(stage,'marker')));
  }finally{rmSync(root,{recursive:true,force:true});}
});
