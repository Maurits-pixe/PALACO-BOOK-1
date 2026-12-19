import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { buildIntegratedAssurance } from '../scripts/integrated-constitutional-assurance.mjs';
import { encodeStorageCheckpoint, verifyStorageCheckpoint } from '../scripts/storage-rollback-checkpoint.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 237 reproduces storage assurance against an exact external checkpoint and rejects rollback',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-rollback-'));
  try{
    const authority=pair('CUSTODY'),witness=pair('CUSTODY'),transition=pair('TRANSITION');
    const registry=encodeExternalAnchorRegistry(1,[witness.entry,transition.entry]);
    const rd=sha(registry),rs=signature(registry,authority),zero='0'.repeat(64);
    const previous=encodeRevocationSnapshot(1,zero,rd,[]);
    const prior=sha(previous),next=encodeRevocationSnapshot(2,prior,rd,[]);
    const fp=transition.entry.fingerprint,report=buildIntegratedAssurance(root,[],0,zero,fp,[],[]);
    const make=(generation=2,revocation=sha(next),assurance=report.digest,signer=witness.entry.fingerprint)=>
      encodeStorageCheckpoint(generation,rd,revocation,zero,assurance,signer);
    const encoded=make(),pin=sha(encoded);
    const check=(body=encoded,digest=pin,generation=2,sig=signature(body,witness),rev=next)=>
      verifyStorageCheckpoint(body,digest,generation,sig,root,[],0,zero,fp,[],[],
        previous,prior,rev,signature(rev,authority),registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
    const result=check();
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.equal(result.freshness,'UNVERIFIED');
    assert.throws(()=>check(make(1)),/anchor mismatch/);
    assert.throws(()=>check(encoded,pin,3),/state mismatch/);
    assert.throws(()=>check(encoded,pin,2,'0'.repeat(128)),/signature/);
    const wrong=make(2,zero);
    assert.throws(()=>check(wrong,sha(wrong)),/revocation mismatch/);
    const bad=make(2,sha(next),zero);
    assert.throws(()=>check(bad,sha(bad)),/assurance mismatch/);
    const revoked=encodeRevocationSnapshot(2,prior,rd,[witness.entry.fingerprint]);
    const blocked=make(2,sha(revoked));
    assert.throws(()=>check(blocked,sha(blocked),2,signature(blocked,witness),revoked),/Ineligible storage witness/);
    const revokedTransition=encodeRevocationSnapshot(2,prior,rd,[fp]);
    const blockedTransition=make(2,sha(revokedTransition));
    assert.throws(()=>check(blockedTransition,sha(blockedTransition),2,signature(blockedTransition,witness),revokedTransition),/Ineligible transition signer/);
    writeFileSync(join(root,'a'.repeat(64)+'.spent'),'unexpected');
    assert.throws(()=>check(),/inventory mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
