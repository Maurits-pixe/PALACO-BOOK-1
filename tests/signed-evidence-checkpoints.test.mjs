import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {encodeEvidenceWitnessRoster} from '../scripts/independent-evidence-witnesses.mjs';
import {encodeEvidenceCheckpoint,encodeCheckpointWitnessStatement,verifySignedEvidenceCheckpoint} from '../scripts/signed-evidence-checkpoints.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const h='a'.repeat(64),commit='b'.repeat(40),zero='0'.repeat(64);
const keys=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const raw=k=>k.publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
const anchorPin=a=>sha('PALACO-BOOK1-CHECKPOINT-ANCHOR-V1\0'+JSON.stringify([1,...a]));
function setup(change=()=>{}){
 const rows=keys.map((k,i)=>['W'+i,'OP'+i,raw(k),'ACTIVE']);
 change(rows);
 const roster=encodeEvidenceWitnessRoster(3,rows);
 const anchor=[h,0,zero,roster.digest,3];
 return prepare(anchor,rows);
}
function prepare(anchor,rows){
 const input=[anchor[0],anchor[1]+1,anchor[2],commit,'c'.repeat(64),'d'.repeat(64),'e'.repeat(64),anchor[3],anchor[4]];
 const cp=encodeEvidenceCheckpoint(input);
 const signatures=keys.slice(0,2).map((k,i)=>['W'+i,sign(null,Buffer.from(encodeCheckpointWitnessStatement(cp.digest,anchor[3],'W'+i)),k.privateKey).toString('hex')]);
 return [input,anchor,anchorPin(anchor),rows,anchor[3],3,signatures];
}
test('phase 334.1 verifies genesis and consecutive signed checkpoints',()=>{
 const a=setup(),first=verifySignedEvidenceCheckpoint(...a);
 assert.equal(first.sequence,1);assert.equal(first.witnessCount,2);
 assert.equal(first.signatureVerification,'ED25519_VERIFIED');
 assert.equal(first.nextAnchorDigest,anchorPin(first.nextAnchor));
 assert.equal(first.digest,sha('PALACO-BOOK1-SIGNED-EVIDENCE-CHECKPOINT-V1\0'+first.encoded));
 const b=prepare([...first.nextAnchor],a[3]),second=verifySignedEvidenceCheckpoint(...b);
 assert.equal(second.sequence,2);assert.notEqual(first.checkpointDigest,second.checkpointDigest);
 assert.equal(second.authorization,'DENY');assert.equal(second.governance,'HOLD');
 assert.equal(second.recoveryExecution,'BLOCKED');assert.equal(second.certification,'NOT_CERTIFIED');
 assert.equal(second.originalEvidenceReplay,'NOT_PERFORMED');assert.equal(second.globalForkDetection,'UNVERIFIED');
 assert.equal(second.rosterSuccession,'NOT_SUPPORTED');
 assert.ok(Object.isFrozen(second));assert.ok(Object.isFrozen(second.nextAnchor));
 b[3].reverse();b[6].reverse();assert.equal(verifySignedEvidenceCheckpoint(...b).digest,second.digest);
});
for(const [name,index,value] of [
 ['commit substitution',3,'f'.repeat(40)],['origin substitution',4,'f'.repeat(64)],
 ['diagnostic substitution',5,'f'.repeat(64)],['witness report substitution',6,'f'.repeat(64)]
])test('phase 334.1 rejects '+name,()=>{const a=setup();a[0][index]=value;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint signature/);});
test('phase 334.1 rejects context mismatch',()=>{const a=setup();a[0][0]='f'.repeat(64);assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/history mismatch/);});
test('phase 334.1 rejects nonzero genesis predecessor',()=>{const a=setup();a[0][2]=h;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/genesis binding/);});
test('phase 334.1 rejects altered anchor under retained pin',()=>{const a=setup();a[1][0]='f'.repeat(64);assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/anchor pin mismatch/);});
test('phase 334.1 rejects inconsistent genesis anchor',()=>{const a=setup();a[1][2]=h;a[2]=anchorPin(a[1]);assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint anchor/);});
function successor(){const a=setup(),r=verifySignedEvidenceCheckpoint(...a);return prepare([...r.nextAnchor],a[3]);}
test('phase 334.1 rejects sequence gap',()=>{const a=successor();a[0][1]++;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/history mismatch/);});
test('phase 334.1 rejects wrong predecessor',()=>{const a=successor();a[0][2]=h;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/history mismatch/);});
test('phase 334.1 rejects replay against advanced anchor',()=>{const a=setup(),r=verifySignedEvidenceCheckpoint(...a);a[1]=[...r.nextAnchor];a[2]=r.nextAnchorDigest;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/history mismatch/);});
test('phase 334.1 rejects roster transition',()=>{const a=setup();a[0][8]++;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/roster continuity mismatch/);});
test('phase 334.1 rejects roster rollback',()=>{const a=setup();a[5]=4;assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/roster continuity mismatch/);});
test('phase 334.1 rejects altered registered roster',()=>{const a=setup();a[3][2][3]='REVOKED';assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/roster pin mismatch/);});
test('phase 334.1 rejects revoked signer',()=>{const a=setup(r=>r[1][3]='REVOKED');assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/witness eligibility mismatch/);});
test('phase 334.1 rejects shared operator',()=>{const a=setup(r=>r[1][1]=r[0][1]);assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/witness eligibility mismatch/);});
test('phase 334.1 rejects duplicate signer',()=>{const a=setup();a[6][1]=a[6][0];assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/witness eligibility mismatch/);});
test('phase 334.1 rejects unknown signer',()=>{const a=setup();a[6][1][0]='UNKNOWN';assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/witness eligibility mismatch/);});
test('phase 334.1 rejects insufficient signatures',()=>{const a=setup();a[6].pop();assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint list/);});
test('phase 334.1 rejects copied signature',()=>{const a=setup();a[6][1][1]=a[6][0][1];assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint signature/);});
test('phase 334.1 rejects accessor without execution',()=>{const a=setup();let called=false;Object.defineProperty(a[0],'4',{get(){called=true;return h;}});assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint field/);assert.equal(called,false);});
test('phase 334.1 rejects proxy checkpoint',()=>{const a=setup();a[0]=new Proxy(a[0],{});assert.throws(()=>verifySignedEvidenceCheckpoint(...a),/Invalid checkpoint tuple/);});
