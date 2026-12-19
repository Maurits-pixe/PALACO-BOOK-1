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
import {encodeIssuanceTimeWitness,encodeFreshnessCausalLink,verifyNonceTemporalPrecedence} from '../scripts/nonce-issuance-temporal-precedence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 273 binds original issuance signature to a distinct time witness and later causal link',()=>{
  const authority=pair('CUSTODY'),witness=pair('CUSTODY'),clock=pair('TIME'),issuer=pair('CUSTODY'),timeWitness=pair('TIME');
  const registry=encodeExternalAnchorRegistry(1,[witness.entry,clock.entry,issuer.entry,timeWitness.entry]);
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
  const issuance=[body,digest,sig,fp];
  function evidence(observedAt=900,linkedAt=1000,who=timeWitness,issuanceSig=sig){
    const w=encodeIssuanceTimeWitness(digest,issuanceSig,nonce,rd,sha(next),observedAt,who.entry.fingerprint);
    const ws=signature(w,who);
    const l=encodeFreshnessCausalLink(sha(inputs[0]),inputs[1],sha(w),ws,nonce,linkedAt,clock.entry.fingerprint);
    return [[w,sha(w),ws,who.entry.fingerprint,observedAt],[l,sha(l),signature(l,clock),linkedAt]];
  }
  const [w,l]=evidence();
  const check=(wi=w,li=l,iss=issuance,anchor=inputs)=>verifyNonceTemporalPrecedence(iss,anchor,wi,li);
  const result=check();
  assert.equal(result.causality,'SIGNED_DEPENDENCY_VERIFIED');
  assert.equal(result.legacyFreshnessSigningOrder,'UNVERIFIED');
  assert.equal(result.clockTrust,'UNVERIFIED');
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.throws(()=>check(...evidence(1000,1000)),/order mismatch/);
  assert.throws(()=>check(...evidence(900,999)),/order mismatch/);
  assert.throws(()=>check(...evidence(900,1001)),/order mismatch/);
  assert.throws(()=>check(...evidence(900,1000,clock)),/Distinct temporal witnesses/);
  assert.throws(()=>check(...evidence(900,1000,witness)),/Ineligible temporal witness/);
  assert.throws(()=>check(...evidence(900,1000,timeWitness,'0'.repeat(128))),/witness commitment mismatch/);
  const wrongW=[...w];wrongW[2]='0'.repeat(128);
  assert.throws(()=>check(wrongW),/Invalid temporal signature/);
  const wrongL=[...l];wrongL[2]='0'.repeat(128);
  assert.throws(()=>check(w,wrongL),/Invalid temporal signature/);
  const otherLink=encodeFreshnessCausalLink(sha(inputs[0]),inputs[1],sha(w[0]),'0'.repeat(128),nonce,1000,clock.entry.fingerprint);
  assert.throws(()=>check(w,[otherLink,sha(otherLink),signature(otherLink,clock),1000]),/causal link mismatch/);
  assert.throws(()=>check(new Proxy(w,{})),/Invalid temporal evidence tuple/);
});
