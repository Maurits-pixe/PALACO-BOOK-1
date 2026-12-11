import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {deriveIXCustodyAnchors} from '../scripts/integrated-constitutional-assurance-ix.mjs';
import {encodeExternalCustodyCheckpoint,verifyExternalCustodyHistory} from '../scripts/independent-external-trust-anchor-custody.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 311 custody binds roster digest rather than signer material',()=>{
  const h=c=>c.repeat(64),zero=h('0'),context=h('a');
  const input={operational:{base:{registry:['registry',h('1'),'key','sig','x','y']},
    roster:['roster',h('2'),'signature','a'.repeat(88),'authority']},
    revocationFreshness:['body','key','sig',h('3'),'nonce','clock']};
  const original={nonceHistoryDigest:h('4'),monitoringHead:h('5'),portableDigest:h('6'),digest:h('7')};
  const attempt={provenanceDigest:h('8')};
  const anchors=deriveIXCustodyAnchors(input,original,attempt);
  assert.deepEqual(anchors.find(r=>r[0]==='ASSESSOR_ROSTER'),['ASSESSOR_ROSTER',h('2')]);
  const keys=Array.from({length:2},()=>generateKeyPairSync('ed25519'));
  const der=keys.map(k=>k.publicKey.export({format:'der',type:'spki'}));
  const fingerprints=der.map(sha);
  const body=encodeExternalCustodyCheckpoint(1,zero,context,anchors,der.map(d=>d.toString('hex')),[]);
  const signatures=keys.map((k,i)=>[fingerprints[i],sign(null,Buffer.from(body),k.privateKey).toString('hex')]);
  const history=[[body,[],signatures]];
  assert.equal(verifyExternalCustodyHistory(history,fingerprints,sha(body),1,context,anchors).digest,sha(body));
  const changed=structuredClone(input);changed.operational.roster[1]=h('9');
  assert.throws(()=>verifyExternalCustodyHistory(history,fingerprints,sha(body),1,context,
    deriveIXCustodyAnchors(changed,original,attempt)),/External custody anchor mismatch/);
  const changedKey=structuredClone(input);changedKey.operational.roster[3]='b'.repeat(88);
  assert.deepEqual(deriveIXCustodyAnchors(changedKey,original,attempt),anchors);
  const malformed=structuredClone(input);malformed.operational.roster[1]='invalid';
  assert.throws(()=>deriveIXCustodyAnchors(malformed,original,attempt),/Invalid IX digest/);
  assert.throws(()=>deriveIXCustodyAnchors(input,{...original,portableDigest:undefined},attempt),/Invalid IX digest/);
  assert.throws(()=>deriveIXCustodyAnchors(input,new Proxy(original,{}),attempt),/Invalid IX input/);
});
