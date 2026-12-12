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
import { encodeNonceIssuance,verifyNonceIssuance,persistNonceIssuance,readNonceIssuance,consumeIssuedNonce,verifyIssuedNonceConsumption } from '../scripts/independent-nonce-issuance-custody.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 264 verifies signed nonce issuance and binds durable consumption',()=>{
  const authority=pair('CUSTODY'),witness=pair('CUSTODY'),clock=pair('TIME'),issuer=pair('CUSTODY');
  const registry=encodeExternalAnchorRegistry(1,[witness.entry,clock.entry,issuer.entry]);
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
  const {inputs,pin}=fixture();
  const body=encodeNonceIssuance(nonce,pin,rd,sha(next),1000,301000,issuer.entry.fingerprint);
  const digest=sha(body),sig=signature(body,issuer),fp=issuer.entry.fingerprint;
  const check=(b=body,p=digest,s=sig,i=fp,a=inputs)=>verifyNonceIssuance(b,p,s,i,a);
  assert.equal(check().authorization,'DENY');
  assert.equal(check().issuanceOrigin,'ATTESTED_NOT_OBSERVED');
  assert.throws(()=>check(body,zero),/commitment mismatch/);
  assert.throws(()=>check(body,digest,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(body,digest,sig,witness.entry.fingerprint),/Ineligible nonce issuer/);
  assert.throws(()=>check(body,digest,sig,clock.entry.fingerprint),/Ineligible nonce issuer/);
  const expired=[...inputs];expired[3]=301000;
  assert.throws(()=>check(body,digest,sig,fp,expired),/window/);
  const changed=encodeNonceIssuance(zero,pin,rd,sha(next),1000,301000,fp);
  assert.throws(()=>check(changed,sha(changed),signature(changed,issuer)),/commitment mismatch/);
  assert.throws(()=>check(body,digest,sig,fp,new Proxy(inputs,{})),/tuple/);
  const root=mkdtempSync(join(tmpdir(),'palaco-nonce-issuance-'));
  try{
    const persist=()=>persistNonceIssuance(root,body,digest,sig,fp,inputs);
    const saved=persist(),path=join(root,nonce+'.nonce-issuance');
    const read=()=>readNonceIssuance(root,body,digest,sig,fp,saved.storageDigest,inputs);
    assert.deepEqual(read(),saved);
    assert.throws(persist,/EEXIST/);
    assert.throws(()=>readNonceIssuance(root,body,digest,sig,fp,zero,inputs),/storage anchor mismatch/);
    const consume=()=>consumeIssuedNonce(root,body,digest,sig,fp,saved.storageDigest,inputs);
    const spent=consume();
    assert.equal(spent.status,'CONSUMED');
    assert.equal(spent.authorization,'DENY');
    assert.equal(verifyIssuedNonceConsumption(root,body,digest,sig,fp,saved.storageDigest,spent.markerDigest,inputs).status,'CONSUMED');
    assert.throws(consume,/EEXIST/);
    assert.throws(()=>consumeFreshnessNonce(root,...inputs),/EEXIST/);
    const bytes=readFileSync(path);writeFileSync(path,Buffer.alloc(bytes.length,65));
    assert.throws(read,/content mismatch/);
    unlinkSync(path);const other=join(root,'other');writeFileSync(other,bytes);symlinkSync(other,path);
    assert.throws(read);
  }finally{rmSync(root,{recursive:true,force:true});}
});
