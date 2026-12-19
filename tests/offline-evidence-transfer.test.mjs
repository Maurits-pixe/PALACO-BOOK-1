import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodePortableEvidence} from '../scripts/cross-platform-evidence-compatibility.mjs';
import {encodeOfflineTransfer,verifyOfflineTransfer,verifyOfflineTransferHistory} from '../scripts/offline-evidence-transfer.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 292 signed offline transfer history rejects rollback and logical identity conflicts',()=>{
  const exporter=pair(),signer=pair(),destination=pair().fp,ctx='a'.repeat(64),zero='0'.repeat(64),id='b'.repeat(64);
  function transfer(sequence,previous,bytes,recipient=destination){
    const bundle=encodePortableEvidence(sequence,ctx,signer.fp,[['ASSURANCE',id,sha(bytes),Buffer.from(bytes).toString('base64')]]);
    const inputs=[bundle,sha(bundle),sequence,ctx,signer.fp,signer.key,sig(bundle,signer)];
    const body=encodeOfflineTransfer(sequence,previous,ctx,recipient,sha(bundle),signer.fp,exporter.fp);
    return [body,sha(body),sig(body,exporter),inputs];
  }
  const first=transfer(1,zero,'original'),second=transfer(2,first[1],'original');
  const check=(history=[first,second],head=second[1],sequence=2)=>verifyOfflineTransferHistory(history,head,sequence,ctx,destination,exporter.fp,exporter.key);
  const report=check();
  assert.equal(report.uniqueEntries,1);
  assert.equal(report.importDisposition,'STAGED_FOR_REVIEW');
  assert.equal(report.persistence,'NOT_PERFORMED');
  assert.equal(report.authorization,'DENY');
  assert.equal(report.recoveryExecution,'BLOCKED');
  assert.throws(()=>check([first]),/Invalid transfer tuple/);
  assert.throws(()=>check([second,first]),/context mismatch/);
  assert.throws(()=>check([first,second],first[1]),/head mismatch/);
  assert.throws(()=>check([first,transfer(2,first[1],'changed')],second[1]),/identity conflict/);
  assert.throws(()=>check([first,transfer(2,'c'.repeat(64),'original')]),/commitment mismatch/);
  assert.throws(()=>check([first,transfer(2,first[1],'original','d'.repeat(64))]),/commitment mismatch/);
  assert.throws(()=>check([first,[second[0],second[1],'0'.repeat(128),second[3]]]),/Invalid transfer signature/);
  const bad=[...second[3]];bad[6]='0'.repeat(128);
  assert.throws(()=>check([first,[second[0],second[1],second[2],bad]]),/Invalid portable evidence signature/);
  assert.throws(()=>check(new Proxy([first,second],{})),/Invalid transfer tuple/);
  assert.throws(()=>encodeOfflineTransfer(1,zero,ctx,destination,first[1],signer.fp,signer.fp),/separation/);
  assert.throws(()=>encodeOfflineTransfer(1,first[1],ctx,destination,first[1],signer.fp,exporter.fp),/predecessor/);
  const single=verifyOfflineTransfer(first[0],first[1],1,zero,ctx,destination,exporter.fp,exporter.key,first[2],first[3]);
  assert.equal(single.recipientPossession,'UNVERIFIED');
});
