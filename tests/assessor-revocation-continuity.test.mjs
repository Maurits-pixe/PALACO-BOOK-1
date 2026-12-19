import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeSignerIndependence } from '../scripts/signer-independence.mjs';
import { encodeAssessorRoster, verifyAssessorRosterAdvance, verifyCurrentAssessorDeclaration } from '../scripts/assessor-revocation-continuity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 245 preserves assessor revocation history and rejects valid declarations from retired assessors',()=>{
  const authority=pair('CUSTODY'),checkpoint=pair('CHECKPOINT'),a=pair('CUSTODY'),b=pair('CUSTODY'),old=pair('CUSTODY'),unknown=pair('CUSTODY');
  const registry=encodeExternalAnchorRegistry(1,[checkpoint.entry]),rd=sha(registry),zero='0'.repeat(64);
  const reg=[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,sig(registry,authority)];
  const af=a.entry.fingerprint,bf=b.entry.fingerprint,of=old.entry.fingerprint;
  const prev=encodeAssessorRoster(1,zero,rd,[af,bf],[of]),pin=sha(prev);
  const make=(active=[af],revoked=[bf,of],generation=2,predecessor=pin,registryDigest=rd)=>
    encodeAssessorRoster(generation,predecessor,registryDigest,active,revoked);
  const next=make();
  const inputs=(body=next,digest=sha(body),signature=sig(body,authority))=>[prev,pin,body,digest,signature];
  const check=(...args)=>verifyAssessorRosterAdvance(...inputs(...args),reg);
  const declaration=p=>{
    const body=encodeSignerIndependence(rd,1,p.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),[{fingerprint:checkpoint.entry.fingerprint,controlDomain:'3'.repeat(64)}]);
    return [body,sha(body),sig(body,p),p.entry.publicKeyHex,p.entry.fingerprint];
  };
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.ok(Object.isFrozen(result.revoked));
  assert.deepEqual(result.revoked,[bf,of].sort());
  assert.equal(verifyCurrentAssessorDeclaration(declaration(a),inputs(),reg).eligibility,'ACTIVE_IN_SUPPLIED_PINNED_ROSTER');
  assert.throws(()=>verifyCurrentAssessorDeclaration(declaration(b),inputs(),reg),/Ineligible assessor/);
  assert.throws(()=>verifyCurrentAssessorDeclaration(declaration(unknown),inputs(),reg),/Ineligible assessor/);
  assert.throws(()=>check(make([af],[bf])),/Historical assessor revocation removed/);
  assert.throws(()=>check(make([af],[of])),/removal lacks revocation/);
  assert.throws(()=>make([af,bf],[bf,of]),/reactivation/);
  assert.throws(()=>check(make([af],[bf,of,unknown.entry.fingerprint])),/Unknown newly revoked/);
  assert.throws(()=>check(make([af,checkpoint.entry.fingerprint])),/role overlap/);
  assert.throws(()=>check(make([af,authority.entry.fingerprint])),/role overlap/);
  assert.throws(()=>check(make([af],[bf,of],3)),/succession/);
  assert.throws(()=>check(next,zero),/anchor mismatch/);
  assert.throws(()=>check(next,sha(next),'0'.repeat(128)),/signature/);
  assert.throws(()=>make([af,af]),/Duplicate/);
  assert.throws(()=>make(new Proxy([af],{})),/Invalid assessor list/);
  const bad=declaration(a);bad[2]='0'.repeat(128);
  assert.throws(()=>verifyCurrentAssessorDeclaration(bad,inputs(),reg),/signature/);
});
