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
import { encodeNonceHistoryCheckpoint,verifyNonceHistory } from '../scripts/external-nonce-rollback-protection.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 265 detects nonce storage rollback against an external signed checkpoint',()=>{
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
  const external=pair('CUSTODY'),root=mkdtempSync(join(tmpdir(),'palaco-nonce-history-'));
  try{
    const saved=persistNonceIssuance(root,body,digest,sig,fp,inputs);
    const spent=consumeIssuedNonce(root,body,digest,sig,fp,saved.storageDigest,inputs);
    const rows=[[nonce,digest,saved.storageDigest,spent.markerDigest]];
    const evidence=[[body,digest,sig,fp,saved.storageDigest,inputs]];
    const witness=external.entry.fingerprint,key=external.entry.publicKeyHex;
    const checkpoint=encodeNonceHistoryCheckpoint(2,zero,rows,witness);
    const pin=sha(checkpoint),signed=signature(checkpoint,external);
    const check=(r=rows,e=evidence,p=pin,s=signed,g=2,prev=zero,k=key,w=witness,c=checkpoint)=>
      verifyNonceHistory(root,r,e,c,p,g,prev,w,k,s);
    const report=check();
    assert.equal(report.count,1);
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.integrity,'MATCHES_SUPPLIED_EXTERNAL_CHECKPOINT');
    assert.equal(report.atomicity,'UNVERIFIED');
    assert.throws(()=>check([],[]),/checkpoint mismatch/);
    assert.throws(()=>check(rows,[]),/coverage mismatch/);
    assert.throws(()=>check(rows,evidence,zero),/checkpoint mismatch/);
    assert.throws(()=>check(rows,evidence,pin,'0'.repeat(128)),/signature/);
    assert.throws(()=>check(rows,evidence,pin,signed,1),/checkpoint mismatch/);
    assert.throws(()=>check(rows,evidence,pin,signed,2,'b'.repeat(64)),/checkpoint mismatch/);
    assert.throws(()=>check(rows,evidence,pin,signed,2,zero,issuer.entry.publicKeyHex),/Untrusted nonce history witness/);
    assert.throws(()=>encodeNonceHistoryCheckpoint(2,zero,[rows[0],rows[0]],witness),/Duplicate historical nonce/);
    assert.throws(()=>check(new Proxy(rows,{})),/Invalid nonce history list/);
    const target=join(root,nonce+'.freshness-spent'),bytes=readFileSync(target);
    unlinkSync(target);assert.throws(()=>check(),/inventory mismatch/);
    writeFileSync(target,bytes);assert.equal(check().count,1);
    writeFileSync(target,Buffer.alloc(bytes.length,65));assert.throws(()=>check(),/marker content/);
    writeFileSync(target,bytes);
    const unexpected=join(root,'b'.repeat(64)+'.freshness-spent');
    writeFileSync(unexpected,bytes);assert.throws(()=>check(),/inventory mismatch/);
    unlinkSync(unexpected);
    const issuancePath=join(root,nonce+'.nonce-issuance'),receipt=readFileSync(issuancePath);
    unlinkSync(issuancePath);assert.throws(()=>check(),/inventory mismatch/);
    writeFileSync(issuancePath,receipt);assert.equal(check().count,1);
    unlinkSync(target);symlinkSync(issuancePath,target);assert.throws(()=>check(),/Invalid nonce history file/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
