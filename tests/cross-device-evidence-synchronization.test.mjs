import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodePortableEvidence} from '../scripts/cross-platform-evidence-compatibility.mjs';
import {encodeOfflineTransfer} from '../scripts/offline-evidence-transfer.mjs';
import {encodeDeviceAcknowledgement,verifyDeviceSynchronization} from '../scripts/cross-device-evidence-synchronization.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 296 recipient signatures bind exact transfer signatures and challenge history',()=>{
  const exporter=pair(),recipient=pair(),signer=pair(),other=pair(),ctx='a'.repeat(64),zero='0'.repeat(64),id='b'.repeat(64);
  const challenges=['1'.repeat(64),'2'.repeat(64)];
  function transfer(sequence,previous,bytes='original'){
    const bundle=encodePortableEvidence(sequence,ctx,signer.fp,[['ASSURANCE',id,sha(bytes),Buffer.from(bytes).toString('base64')]]);
    const inputs=[bundle,sha(bundle),sequence,ctx,signer.fp,signer.key,sig(bundle,signer)];
    const body=encodeOfflineTransfer(sequence,previous,ctx,recipient.fp,sha(bundle),signer.fp,exporter.fp);
    return [body,sha(body),sig(body,exporter),inputs];
  }
  const first=transfer(1,zero),second=transfer(2,first[1]);
  const inputs=[[first,second],second[1],2,ctx,recipient.fp,exporter.fp,exporter.key];
  function ack(sequence,previous,row,challenge,who=recipient){
    const body=encodeDeviceAcknowledgement(sequence,previous,ctx,recipient.fp,exporter.fp,row[1],row[2],challenge);
    return [body,sha(body),sig(body,who)];
  }
  const a=ack(1,zero,first,challenges[0]),b=ack(2,a[1],second,challenges[1]);
  const check=(rows=[a,b],head=b[1],pins=challenges,key=recipient.key,ti=inputs)=>verifyDeviceSynchronization(ti,rows,key,pins,head);
  const result=check();
  assert.equal(result.recipientPossession,'SIGNED_CHALLENGE_VERIFIED');
  assert.equal(result.transport,'NOT_OBSERVED');
  assert.equal(result.persistence,'NOT_PERFORMED');
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.throws(()=>check([a]),/Invalid device tuple/);
  assert.throws(()=>check([b,a]),/acknowledgement binding mismatch/);
  assert.throws(()=>check([a,b],a[1]),/head mismatch/);
  assert.throws(()=>check([a,b],b[1],[challenges[0],challenges[0]]),/Repeated device challenge/);
  assert.throws(()=>check([a,b],b[1],[challenges[0],'3'.repeat(64)]),/binding mismatch/);
  assert.throws(()=>check([a,b],b[1],challenges,other.key),/Untrusted recipient key/);
  assert.throws(()=>check([a,ack(2,a[1],second,challenges[1],other)]),/Invalid recipient signature/);
  assert.throws(()=>check([a,ack(2,zero,second,challenges[1])]),/Invalid device predecessor/);
  assert.throws(()=>check([a,ack(2,a[1],first,challenges[1])]),/binding mismatch/);
  assert.throws(()=>check([a,ack(2,a[1],[second[0],second[1],'0'.repeat(128)],challenges[1])]),/binding mismatch/);
  const changed=transfer(2,first[1],'changed');
  assert.throws(()=>check([a,b],b[1],challenges,recipient.key,[[first,changed],changed[1],...inputs.slice(2)]),/identity conflict/);
  assert.throws(()=>check(new Proxy([a,b],{})),/Invalid device tuple/);
  assert.throws(()=>ack(1,zero,first,zero),/Invalid device predecessor or challenge/);
});
