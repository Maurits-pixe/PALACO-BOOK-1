import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeStorageCheckpoint } from '../scripts/storage-rollback-checkpoint.mjs';
import { encodeSignerIndependence } from '../scripts/signer-independence.mjs';
import { encodeWitnessCheckpoint, verifyMultiWitnessCheckpoint } from '../scripts/multi-witness-checkpoint.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 243 requires distinct eligible witnesses over the same pinned checkpoint and policy',()=>{
  const authority=pair('CUSTODY'), assessor=pair('CUSTODY'), a=pair('CUSTODY'), b=pair('CUSTODY'), c=pair('CUSTODY'), clock=pair('TIME');
  const entries=[a.entry,b.entry,c.entry,clock.entry],zero='0'.repeat(64);
  const registry=encodeExternalAnchorRegistry(1,entries),rd=sha(registry);
  const reg=[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,signature(registry,authority)];
  const ind=encodeSignerIndependence(rd,1,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),entries.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
  const independence=[ind,sha(ind),signature(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint];
  const prev=encodeRevocationSnapshot(1,zero,rd,[]);
  function fixture(revoked=[]){
    const next=encodeRevocationSnapshot(2,sha(prev),rd,revoked);
    const rev=[prev,sha(prev),next,signature(next,authority)];
    const storage=encodeStorageCheckpoint(2,rd,sha(next),zero,zero,a.entry.fingerprint),pin=sha(storage);
    const body=encodeWitnessCheckpoint(pin,2,rd,sha(next),sha(ind),2);
    const row=p=>[p.entry.fingerprint,signature(body,p)];
    const check=(rows=[row(a),row(b)],threshold=2,digest=pin,generation=2)=>
      verifyMultiWitnessCheckpoint(storage,digest,generation,threshold,rows,independence,rev,reg);
    return {check,row};
  }
  const {check,row}=fixture();
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.equal(result.quorum,'VERIFIED_DISTINCT_ATTESTED_DOMAINS');
  assert.equal(result.independence,'UNVERIFIED_IN_REAL_WORLD');
  assert.deepEqual(result.witnesses,[a.entry.fingerprint,b.entry.fingerprint].sort());
  assert.equal(check([row(b),row(a)]).digest,result.digest);
  assert.throws(()=>check([row(a)]),/quorum size/);
  assert.throws(()=>check([row(a),row(a)]),/Duplicate witness/);
  assert.throws(()=>check([row(b),row(c)]),/Primary storage witness absent/);
  assert.throws(()=>check([row(a),row(clock)]),/Ineligible checkpoint witness/);
  assert.throws(()=>check([row(a),[b.entry.fingerprint,'0'.repeat(128)]]),/Invalid witness signature/);
  assert.throws(()=>check([row(a),row(b),row(c)],3),/Invalid witness signature/);
  assert.throws(()=>check(undefined,1),/Invalid quorum policy/);
  assert.throws(()=>check(undefined,2,zero),/commitment mismatch/);
  assert.throws(()=>check(undefined,2,undefined,3),/state mismatch/);
  assert.throws(()=>fixture([b.entry.fingerprint]).check(),/Ineligible checkpoint witness/);
  assert.throws(()=>check(new Proxy([row(a),row(b)],{})),/quorum size/);
});
