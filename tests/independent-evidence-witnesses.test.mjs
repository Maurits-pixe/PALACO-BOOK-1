import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {encodeEvidenceWitnessRoster,encodeEvidenceWitnessStatement,verifyEvidenceWitnesses} from '../scripts/independent-evidence-witnesses.mjs';
const h='a'.repeat(64),commit='b'.repeat(40),origin='c'.repeat(64),diagnostic='d'.repeat(64);
const sha=v=>createHash('sha256').update(v).digest('hex');
const keys=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const raw=k=>k.publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
function setup(change=()=>{}){
 const rows=keys.map((k,i)=>['W'+i,'OP'+i,raw(k),'ACTIVE']);
 change(rows);
 const roster=encodeEvidenceWitnessRoster(3,rows);
 const signatures=keys.slice(0,2).map((k,i)=>['W'+i,sign(null,Buffer.from(encodeEvidenceWitnessStatement(h,commit,origin,diagnostic,roster.digest,3,'W'+i)),k.privateKey).toString('hex')]);
 return [h,commit,origin,diagnostic,3,rows,roster.digest,3,signatures];
}
test('phase 333.1 verifies two genuine Ed25519 signatures without granting authority',()=>{
 const a=setup(),r=verifyEvidenceWitnesses(...a);
 assert.equal(r.witnessCount,2);assert.equal(r.signatureVerification,'ED25519_VERIFIED');
 assert.equal(r.digest,sha('PALACO-BOOK1-EVIDENCE-WITNESS-REVIEW-V1\0'+r.encoded));
 assert.equal(r.authorization,'DENY');assert.equal(r.governance,'HOLD');
 assert.equal(r.recoveryExecution,'BLOCKED');assert.equal(r.certification,'NOT_CERTIFIED');
 assert.equal(r.organizationalIndependence,'UNVERIFIED');assert.equal(r.rosterSuccession,'UNVERIFIED');
 assert.ok(Object.isFrozen(r));
 a[5].reverse();a[8].reverse();assert.equal(verifyEvidenceWitnesses(...a).digest,r.digest);
});
for(const [name,index,value] of [
 ['context replay',0,'e'.repeat(64)],['commit replay',1,'e'.repeat(40)],['origin replay',2,'e'.repeat(64)],['diagnostic replay',3,'e'.repeat(64)]
])test('phase 333.1 rejects '+name,()=>{const a=setup();a[index]=value;assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness signature/);});
test('phase 333.1 rejects rollback under externally supplied revision floor',()=>{const a=setup();a[7]=4;assert.throws(()=>verifyEvidenceWitnesses(...a),/roster rollback/);});
test('phase 333.1 rejects mismatched roster pin',()=>{const a=setup();a[6]=h;assert.throws(()=>verifyEvidenceWitnesses(...a),/roster pin mismatch/);});
test('phase 333.1 rejects revoked witness even with valid signature',()=>{const a=setup(r=>r[1][3]='REVOKED');assert.throws(()=>verifyEvidenceWitnesses(...a),/eligibility or independence/);});
test('phase 333.1 rejects witnesses sharing declared operator',()=>{const a=setup(r=>r[1][1]=r[0][1]);assert.throws(()=>verifyEvidenceWitnesses(...a),/eligibility or independence/);});
test('phase 333.1 rejects repeated public key',()=>assert.throws(()=>setup(r=>r[1][2]=r[0][2]),/duplicate witness registration/));
test('phase 333.1 rejects repeated witness ID',()=>assert.throws(()=>setup(r=>r[1][0]=r[0][0]),/duplicate witness registration/));
test('phase 333.1 rejects duplicate signatures',()=>{const a=setup();a[8][1]=a[8][0];assert.throws(()=>verifyEvidenceWitnesses(...a),/eligibility or independence/);});
test('phase 333.1 rejects insufficient signatures',()=>{const a=setup();a[8].pop();assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness list/);});
test('phase 333.1 rejects unknown witness',()=>{const a=setup();a[8][1][0]='UNKNOWN';assert.throws(()=>verifyEvidenceWitnesses(...a),/eligibility or independence/);});
test('phase 333.1 rejects modified signature',()=>{const a=setup();const s=Buffer.from(a[8][1][1],'hex');s[0]^=1;a[8][1][1]=s.toString('hex');assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness signature/);});
test('phase 333.1 rejects signature copied to another witness',()=>{const a=setup();a[8][1][1]=a[8][0][1];assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness signature/);});
test('phase 333.1 rejects replay against newly pinned roster revision',()=>{const a=setup();a[4]=4;a[6]=encodeEvidenceWitnessRoster(4,a[5]).digest;assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness signature/);});
test('phase 333.1 rejects accessor without execution',()=>{const a=setup();let called=false;Object.defineProperty(a[8][0],'1',{get(){called=true;return '0'.repeat(128);}});assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness field/);assert.equal(called,false);});
test('phase 333.1 rejects proxy roster',()=>{const a=setup();a[5]=new Proxy(a[5],{});assert.throws(()=>verifyEvidenceWitnesses(...a),/Invalid witness list/);});
