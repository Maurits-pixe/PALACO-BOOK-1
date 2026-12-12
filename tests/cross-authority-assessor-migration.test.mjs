import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeAuthorityRotation, verifyAuthorityRotation } from '../scripts/registry-authority-rotation.mjs';
import { encodeAssessorRoster } from '../scripts/assessor-revocation-continuity.mjs';
import { encodeAssessorMigration,verifyAssessorMigration } from '../scripts/cross-authority-assessor-migration.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
function reg(g,entries,p){
  const body=encodeExternalAnchorRegistry(g,entries);
  return [body,sha(body),g,p.entry.publicKeyHex,p.entry.fingerprint,sig(body,p)];
}
test('phase 255 migrates exact assessor membership across dual signed authority rotation',()=>{
  const old=pair('CUSTODY'),next=pair('CUSTODY'),cp=pair('CHECKPOINT'),assessor=pair('CUSTODY'),retired=pair('CUSTODY');
  const oldReg=reg(1,[cp.entry],old),newReg=reg(2,[cp.entry],next),zero='0'.repeat(64);
  const prev=encodeRevocationSnapshot(1,zero,oldReg[1],[]);
  const current=encodeRevocationSnapshot(2,sha(prev),oldReg[1],[]);
  const newRev=encodeRevocationSnapshot(3,sha(current),newReg[1],[old.entry.fingerprint]);
  const rotation=encodeAuthorityRotation(oldReg[1],newReg[1],1,2,old.entry.fingerprint,next.entry.fingerprint,sha(current),sha(newRev));
  const rotationInputs=[sha(rotation),sig(rotation,old),sig(rotation,next),oldReg,newReg,[prev,sha(prev),current,sig(current,old)],[newRev,sig(newRev,next)]];
  const a=assessor.entry.fingerprint,b=retired.entry.fingerprint;
  const previous=encodeAssessorRoster(1,zero,oldReg[1],[a,b],[]);
  const roster=encodeAssessorRoster(2,sha(previous),oldReg[1],[a],[b]);
  const oldRoster=[previous,sha(previous),roster,sha(roster),sig(roster,old)];
  const migrated=encodeAssessorRoster(3,sha(roster),newReg[1],[a],[b]);
  const body=encodeAssessorMigration(sha(rotation),sha(roster),sha(migrated),old.entry.fingerprint,next.entry.fingerprint);
  const check=(pin=sha(body),os=sig(body,old),ns=sig(body,next),rot=rotationInputs,prior=oldRoster,target=migrated)=>
    verifyAssessorMigration(pin,os,ns,rot,prior,target);
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.deepEqual(result.active,[a]);
  assert.deepEqual(result.revoked,[b]);
  assert.equal(result.generation,3);
  assert.equal(result.rosterDigest,sha(migrated));
  assert.throws(()=>check(zero),/commitment mismatch/);
  assert.throws(()=>check(undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(undefined,undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,encodeAssessorRoster(3,sha(roster),newReg[1],[a],[])),/roster continuity/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,encodeAssessorRoster(3,sha(roster),newReg[1],[a,b],[])),/roster continuity/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,encodeAssessorRoster(4,sha(roster),newReg[1],[a],[b])),/roster continuity/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,encodeAssessorRoster(3,zero,newReg[1],[a],[b])),/roster continuity/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,encodeAssessorRoster(3,sha(roster),oldReg[1],[a],[b])),/roster continuity/);
  const altered=[...rotationInputs];altered[1]='0'.repeat(128);
  assert.throws(()=>check(undefined,undefined,undefined,altered),/rotation signature/);
  const invalid=[...oldRoster];invalid[4]='0'.repeat(128);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,invalid),/roster signature/);
  const overlapPrev=encodeAssessorRoster(1,zero,oldReg[1],[next.entry.fingerprint],[]);
  const overlapNext=encodeAssessorRoster(2,sha(overlapPrev),oldReg[1],[next.entry.fingerprint],[]);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,[overlapPrev,sha(overlapPrev),overlapNext,sha(overlapNext),sig(overlapNext,old)]),/key overlap/);
});
