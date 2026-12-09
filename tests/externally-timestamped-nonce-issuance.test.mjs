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
import {encodeExternalNonceTimestamp,verifyExternallyTimestampedNonce} from '../scripts/externally-timestamped-nonce-issuance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 283 verifies dual externally signed timestamp intervals',()=>{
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
  const a=pair('TIME'),b=pair('TIME');
  const keys=[a,b].map(p=>[p.entry.publicKeyHex,p.entry.fingerprint]);
  function receipt(p,serial,earliest,latest,issSig=sig){
    const body=encodeExternalNonceTimestamp(digest,issSig,nonce,rd,p.entry.fingerprint,serial,earliest,latest);
    return [body,signature(body,p)];
  }
  const r1=receipt(a,'1'.repeat(64),800,850),r2=receipt(b,'2'.repeat(64),820,870);
  const rows=[r1,r2],pins=rows.map(r=>sha(r[0]));
  const verify=(rr=rows,kk=keys,pp=rr.map(r=>sha(r[0])))=>verifyExternallyTimestampedNonce(issuance,inputs,w,l,rr,kk,pp);
  const result=verify();
  assert.equal(result.timestampEvidence,'DUAL_SIGNED_INTERVALS_VERIFIED');
  assert.equal(result.clockTrust,'UNVERIFIED');
  assert.equal(result.rfc3161,'NOT_IMPLEMENTED');
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.equal(verify([...rows].reverse()).digest,result.digest);
  assert.throws(()=>verify(rows,keys,[zero,pins[1]]),/commitment mismatch/);
  assert.throws(()=>verify([r1,[r2[0],'0'.repeat(128)]]),/Invalid timestamp signature/);
  assert.throws(()=>verify([r1,receipt(b,'2'.repeat(64),860,880)]),/intervals disagree/);
  assert.throws(()=>verify([r1,receipt(b,'2'.repeat(64),820,901)]),/precedence mismatch/);
  assert.throws(()=>verify([r1,receipt(b,'1'.repeat(64),820,870)]),/identity mismatch/);
  assert.throws(()=>verify([r1,receipt(a,'2'.repeat(64),820,870)]),/identity mismatch/);
  assert.throws(()=>verify(rows,[keys[0],keys[0]]),/Distinct timestamp authorities/);
  assert.throws(()=>verify(rows,[keys[0],[clock.entry.publicKeyHex,clock.entry.fingerprint]]),/overlaps registry/);
  assert.throws(()=>verify([r1,receipt(b,'2'.repeat(64),820,870,'0'.repeat(128))]),/issuance binding mismatch/);
  assert.throws(()=>receipt(b,'2'.repeat(64),100,1101),/Invalid timestamp interval/);
  assert.throws(()=>verify(new Proxy(rows,{}),keys,pins),/Invalid timestamp tuple/);
});
