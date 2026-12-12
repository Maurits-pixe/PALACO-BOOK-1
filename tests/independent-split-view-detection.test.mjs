import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash,generateKeyPairSync,sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeSignerIndependence } from '../scripts/signer-independence.mjs';
import { encodeAssessorRoster } from '../scripts/assessor-revocation-continuity.mjs';
import { encodeRegisterObservation,compareRegisterObservations } from '../scripts/independent-split-view-detection.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 257 detects conflicts between distinct eligible signed observations without selecting a head',()=>{
  const authority=pair('CUSTODY'),a=pair('CUSTODY'),b=pair('CUSTODY'),clock=pair('TIME'),assessor=pair('CUSTODY');
  const entries=[a.entry,b.entry,clock.entry],registry=encodeExternalAnchorRegistry(1,entries),rd=sha(registry);
  const reg=[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,sig(registry,authority)];
  const zero='0'.repeat(64),context='c'.repeat(64),first='a'.repeat(64),second='b'.repeat(64);
  const prev=encodeRevocationSnapshot(1,zero,rd,[]);
  const current=encodeRevocationSnapshot(2,sha(prev),rd,[]);
  const rev=[prev,sha(prev),current,sig(current,authority)];
  const ind=encodeSignerIndependence(rd,1,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),
    entries.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
  const independence=[ind,sha(ind),sig(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint];
  const rp=encodeAssessorRoster(1,zero,rd,[assessor.entry.fingerprint],[]);
  const rn=encodeAssessorRoster(2,sha(rp),rd,[assessor.entry.fingerprint],[]);
  const roster=[rp,sha(rp),rn,sha(rn),sig(rn,authority)];
  function observation(head,p,g=3,ctx=context,eligibility=sha(current)){
    const encoded=encodeRegisterObservation(rd,1,eligibility,g,ctx,head,p.entry.fingerprint);
    return [head,p.entry.fingerprint,sig(encoded,p)];
  }
  const left=observation(first,a),right=observation(second,b);
  const check=(l=left,r=right,pin=sha(current),g=3,ctx=context,rv=rev,rr=roster)=>
    compareRegisterObservations(l,r,reg,rv,independence,rr,pin,g,ctx);
  const result=check();
  assert.equal(result.disposition,'QUARANTINE_REQUIRED');
  assert.equal(result.comparison,'CONFLICTING_SIGNED_OBSERVATIONS');
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.equal(result.underlyingHistories,'UNVERIFIED');
  assert.equal(check(right,left).digest,result.digest);
  assert.equal(check(left,observation(first,b)).comparison,'MATCHING_SIGNED_OBSERVATIONS');
  assert.equal(check(left,observation(first,b)).disposition,'NO_CONFLICT_OBSERVED');
  assert.throws(()=>check(left,observation(second,a)),/Distinct observation witnesses/);
  assert.throws(()=>check(left,observation(second,clock)),/Ineligible observation witness/);
  assert.throws(()=>check(left,[second,b.entry.fingerprint,'0'.repeat(128)]),/signature/);
  assert.throws(()=>check(left,observation(second,b,4)),/signature/);
  assert.throws(()=>check(left,observation(second,b,3,zero)),/signature/);
  assert.throws(()=>check(left,right,zero),/eligibility anchor mismatch/);
  assert.throws(()=>check(left,right,undefined,4),/signature/);
  assert.throws(()=>check(left,right,undefined,undefined,zero),/signature/);
  assert.throws(()=>check(new Proxy(left,{})),/Invalid split-view tuple/);
  const revoked=encodeRevocationSnapshot(2,sha(prev),rd,[b.entry.fingerprint]);
  assert.throws(()=>check(observation(first,a,3,context,sha(revoked)),observation(second,b,3,context,sha(revoked)),
    sha(revoked),3,context,[prev,sha(prev),revoked,sig(revoked,authority)]),/Ineligible observation witness/);
  const retired=encodeAssessorRoster(2,sha(rp),rd,[],[assessor.entry.fingerprint]);
  assert.throws(()=>check(left,right,undefined,undefined,undefined,undefined,[rp,sha(rp),retired,sha(retired),sig(retired,authority)]),/Ineligible assessor declaration/);
});
