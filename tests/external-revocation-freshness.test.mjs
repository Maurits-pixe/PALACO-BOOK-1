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
import { encodeRevocationFreshness,verifyRevocationFreshness,consumeRevocationFreshness } from '../scripts/external-revocation-freshness.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 256 binds revocation freshness to exact pins and shared durable nonce consumption',()=>{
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
  const {inputs}=fixture();
  const body=encodeRevocationFreshness(rd,1,sha(next),2,sha(inputs[0]),nonce,witness.entry.fingerprint);
  const check=(b=body,pin=sha(b),sig=signature(b,witness),rev=sha(next),gen=2,signer=witness.entry.fingerprint,args=inputs)=>
    verifyRevocationFreshness(b,pin,sig,rev,gen,signer,args);
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.globalLatestState,'UNVERIFIED');
  assert.equal(result.generation,2);
  assert.throws(()=>check(body,zero),/commitment mismatch/);
  assert.throws(()=>check(body,sha(body),'0'.repeat(128)),/signature/);
  assert.throws(()=>check(body,undefined,undefined,zero),/anchor mismatch/);
  assert.throws(()=>check(body,undefined,undefined,undefined,1),/anchor mismatch/);
  assert.throws(()=>check(body,undefined,undefined,undefined,undefined,clock.entry.fingerprint),/Ineligible/);
  const expired=[...inputs];expired[3]=301000;
  assert.throws(()=>check(body,undefined,undefined,undefined,undefined,undefined,expired),/window/);
  const wrongNonce=[...inputs];wrongNonce[2]=zero;
  assert.throws(()=>check(body,undefined,undefined,undefined,undefined,undefined,wrongNonce),/anchor mismatch/);
  assert.throws(()=>check(body,undefined,undefined,undefined,undefined,undefined,new Proxy(inputs,{})),/tuple/);
  const root=mkdtempSync(join(tmpdir(),'palaco-revocation-freshness-'));
  try{
    const consume=()=>consumeRevocationFreshness(root,body,sha(body),signature(body,witness),sha(next),2,witness.entry.fingerprint,inputs);
    const saved=consume();
    assert.equal(saved.nonceStatus,'CONSUMED');
    assert.equal(readConsumedFreshnessNonce(root,nonce,sha(inputs[0]),saved.markerDigest).status,'CONSUMED');
    assert.throws(consume,/EEXIST/);
    assert.throws(()=>consumeFreshnessNonce(root,...inputs),/EEXIST/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
