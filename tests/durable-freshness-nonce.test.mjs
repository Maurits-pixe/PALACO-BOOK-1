import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,rmSync,readFileSync,writeFileSync,unlinkSync,symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { consumeFreshnessNonce,readConsumedFreshnessNonce } from '../scripts/durable-freshness-nonce.mjs';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeStorageCheckpoint } from '../scripts/storage-rollback-checkpoint.mjs';
import { encodeAnchorFreshness, verifyAnchorFreshness } from '../scripts/external-anchor-freshness.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 254 consumes verified freshness nonces once and detects marker substitution',()=>{
  const authority=pair('CUSTODY'),witness=pair('CUSTODY'),clock=pair('TIME');
  const registry=encodeExternalAnchorRegistry(1,[witness.entry,clock.entry]);
  const rd=sha(registry),rs=signature(registry,authority),zero='0'.repeat(64),nonce='a'.repeat(64);
  const prev=encodeRevocationSnapshot(1,zero,rd,[]);
  const prior=sha(prev),next=encodeRevocationSnapshot(2,prior,rd,[]);
  const fixture=(rev=next,signer=clock)=>{
    const storage=encodeStorageCheckpoint(2,rd,sha(rev),zero,zero,witness.entry.fingerprint);
    const pin=sha(storage);
    const body=encodeAnchorFreshness(pin,2,rd,sha(rev),nonce,1000,301000,signer.entry.fingerprint);
    const check=(now=1000,n=nonce,sig=signature(body,signer),ss=signature(storage,witness),digest=pin)=>
      verifyAnchorFreshness(body,sig,n,now,storage,digest,2,ss,prev,prior,rev,signature(rev,authority),
        registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
    return {check,pin,inputs:[body,signature(body,signer),nonce,1000,storage,pin,2,signature(storage,witness),prev,prior,rev,signature(rev,authority),registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs]};
  };
  const {check,inputs}=fixture();
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.clockTrust,'UNVERIFIED');
  assert.equal(result.storageReproduction,'NOT_PERFORMED');
  assert.equal(check(300999).freshness,'WITHIN_SUPPLIED_TRUSTED_TIME_WINDOW');
  assert.throws(()=>check(999),/window/);
  assert.throws(()=>check(301000),/window/);
  assert.throws(()=>check(1000,zero),/anchor mismatch/);
  assert.throws(()=>check(1000,nonce,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(1000,nonce,undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(1000,nonce,undefined,undefined,zero),/anchor mismatch/);
  assert.throws(()=>fixture(next,witness).check(),/Ineligible/);
  assert.throws(()=>fixture(encodeRevocationSnapshot(2,prior,rd,[clock.entry.fingerprint])).check(),/Ineligible/);
  assert.throws(()=>fixture(encodeRevocationSnapshot(2,prior,rd,[witness.entry.fingerprint])).check(),/Ineligible/);
  assert.throws(()=>encodeAnchorFreshness(zero,2,rd,sha(next),nonce,1000,301001,clock.entry.fingerprint),/window/);
  assert.throws(()=>encodeAnchorFreshness(zero,2,rd,sha(next),nonce,1000,1000,clock.entry.fingerprint),/window/);
  assert.throws(()=>check(NaN),/time/);
  const root=mkdtempSync(join(tmpdir(),'palaco-freshness-nonce-'));
  try{
    const path=join(root,nonce+'.freshness-spent');
    const invalid=[...inputs];invalid[3]=301000;
    assert.throws(()=>consumeFreshnessNonce(root,...invalid),/window/);
    const saved=consumeFreshnessNonce(root,...inputs);
    const bytes=readFileSync(path);
    assert.equal(saved.status,'CONSUMED');
    assert.equal(saved.authorization,'DENY');
    assert.equal(saved.recoveryExecution,'BLOCKED');
    const read=()=>readConsumedFreshnessNonce(root,nonce,saved.attestationDigest,saved.markerDigest);
    assert.deepEqual(read(),saved);
    assert.throws(()=>consumeFreshnessNonce(root,...inputs),/EEXIST/);
    assert.deepEqual(readFileSync(path),bytes);
    assert.throws(()=>readConsumedFreshnessNonce(root,nonce,saved.attestationDigest,zero),/anchor mismatch/);
    writeFileSync(path,Buffer.alloc(bytes.length,65));
    assert.throws(read,/marker content/);
    writeFileSync(path,'short');assert.throws(read,/size or type/);
    unlinkSync(path);
    const other=join(root,'other');writeFileSync(other,bytes);symlinkSync(other,path);
    assert.throws(read);
    assert.throws(()=>consumeFreshnessNonce(root,...inputs),/EEXIST/);
    unlinkSync(path);writeFileSync(path,bytes);
    assert.deepEqual(read(),saved);
  }finally{rmSync(root,{recursive:true,force:true});}
});
