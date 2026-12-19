import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeRevocationSnapshot } from '../scripts/historical-revocation-continuity.mjs';
import { encodeAuthorityRotation, verifyAuthorityRotation } from '../scripts/registry-authority-rotation.mjs';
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
test('phase 244 requires dual signed succession and permanently retires the previous authority',()=>{
  const old=pair('CUSTODY'),next=pair('CUSTODY'),active=pair('CHECKPOINT'),revoked=pair('TIME');
  const oldReg=reg(1,[active.entry,revoked.entry],old),zero='0'.repeat(64);
  const prev=encodeRevocationSnapshot(1,zero,oldReg[1],[]);
  const current=encodeRevocationSnapshot(2,sha(prev),oldReg[1],[revoked.entry.fingerprint]);
  const rev=[prev,sha(prev),current,sig(current,old)];
  const newReg=reg(2,[active.entry],next);
  const newRev=encodeRevocationSnapshot(3,sha(current),newReg[1],[revoked.entry.fingerprint,old.entry.fingerprint]);
  const body=encodeAuthorityRotation(oldReg[1],newReg[1],1,2,old.entry.fingerprint,next.entry.fingerprint,sha(current),sha(newRev));
  const check=(pin=sha(body),os=sig(body,old),ns=sig(body,next),nr=newReg,rv=newRev,rs=sig(newRev,next))=>
    verifyAuthorityRotation(pin,os,ns,oldReg,nr,rev,rv,rs);
  const result=check();
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.equal(result.generation,2);
  assert.deepEqual(result.retired,[revoked.entry.fingerprint,old.entry.fingerprint].sort());
  assert.throws(()=>check(zero),/commitment mismatch/);
  assert.throws(()=>check(undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(undefined,undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,undefined,'0'.repeat(128)),/signature/);
  assert.throws(()=>check(undefined,undefined,undefined,undefined,encodeRevocationSnapshot(3,sha(current),newReg[1],[old.entry.fingerprint])),/revocation continuity/);
  assert.throws(()=>check(undefined,undefined,undefined,reg(2,[active.entry,revoked.entry],next)),/reactivation/);
  assert.throws(()=>check(undefined,undefined,undefined,reg(2,[active.entry,old.entry],next)),/reactivation/);
  assert.throws(()=>check(undefined,undefined,undefined,reg(2,[{...active.entry,role:'TIME'}],next)),/role changed/);
  assert.throws(()=>check(undefined,undefined,undefined,reg(2,[revoked.entry],active)),/Ineligible successor/);
  assert.throws(()=>encodeAuthorityRotation(oldReg[1],newReg[1],1,3,old.entry.fingerprint,next.entry.fingerprint,sha(current),sha(newRev)),/generation/);
});
