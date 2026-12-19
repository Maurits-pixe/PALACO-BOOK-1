import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {encodeExternalCustodyCheckpoint} from '../scripts/independent-external-trust-anchor-custody.mjs';
import {encodeCustodyPublicationReceipt,verifyCustodyPublicationHistory} from '../scripts/independent-trust-anchor-publication-receipts.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {fp:sha(der),key:der.toString('hex'),privateKey};
}
const sig=(body,p)=>[p.fp,sign(null,Buffer.from(body),p.privateKey).toString('hex')];
test('phase 282 verifies complete signed publication history against original custody generations',()=>{
  const a=pair(),b=pair(),c=pair(),p=pair(),q=pair(),zero='0'.repeat(64),ctx='a'.repeat(64);
  const anchors=['REGISTRY','REVOCATION','ASSESSOR_ROSTER','NONCE_HISTORY','MONITORING_HEAD','CI_PROVENANCE','PORTABLE_BUNDLE','ASSURANCE'].map((k,i)=>[k,String(i+1).repeat(64)]);
  const first=encodeExternalCustodyCheckpoint(1,zero,ctx,anchors,[a.key,b.key],[]);
  const second=encodeExternalCustodyCheckpoint(2,sha(first),ctx,anchors,[b.key,c.key],[a.fp]);
  const history=[[first,[],[sig(first,a),sig(first,b)]],[second,[sig(second,a),sig(second,b)],[sig(second,b),sig(second,c)]]];
  const custody=[history,[a.fp,b.fp],sha(second),2,ctx,anchors];
  const keys=[p.key,q.key],pins=[p.fp,q.fp];
  const receipt=(g,prior,source,id,t)=>{
    const body=encodeCustodyPublicationReceipt(g,prior,ctx,source,id,t,pins);
    return [body,[sig(body,p),sig(body,q)]];
  };
  const r1=receipt(1,zero,sha(first),'1'.repeat(64),1000);
  const r2=receipt(2,sha(r1[0]),sha(second),'2'.repeat(64),2000);
  const rows=[r1,r2],head=sha(r2[0]);
  const check=(rr=rows,h=head,now=2500,k=keys,pp=pins,ci=custody)=>verifyCustodyPublicationHistory(ci,rr,k,pp,h,now);
  const result=check();
  assert.equal(result.generation,2);
  assert.equal(result.actualPublication,'ATTESTED_NOT_OBSERVED');
  assert.equal(result.authorization,'DENY');
  assert.equal(result.recoveryExecution,'BLOCKED');
  assert.throws(()=>check([r1]),/coverage mismatch/);
  assert.throws(()=>check(rows,zero),/external head mismatch/);
  assert.throws(()=>check(rows,head,1500),/chronology or identity/);
  assert.throws(()=>check([r2,r1]),/binding mismatch/);
  assert.throws(()=>check([r1,receipt(2,zero,sha(second),'2'.repeat(64),2000)]),/binding mismatch/);
  assert.throws(()=>check([r1,receipt(2,sha(r1[0]),sha(first),'2'.repeat(64),2000)]),/binding mismatch/);
  assert.throws(()=>check([r1,receipt(2,sha(r1[0]),sha(second),'1'.repeat(64),2000)]),/chronology or identity/);
  assert.throws(()=>check([r1,receipt(2,sha(r1[0]),sha(second),'2'.repeat(64),1000)]),/chronology or identity/);
  assert.throws(()=>check([r1,[r2[0],[sig(r2[0],p),sig(r2[0],p)]]]),/Duplicate publication signature/);
  assert.throws(()=>check([r1,[r2[0],[sig(r2[0],p),[q.fp,'0'.repeat(128)]]]]),/Invalid publication signature/);
  assert.throws(()=>check(rows,head,2500,[a.key,q.key],[a.fp,q.fp]),/overlaps custody history/);
  assert.throws(()=>check(rows,head,2500,[p.key,p.key],pins),/Untrusted publication witnesses/);
  assert.throws(()=>check(new Proxy(rows,{})),/Invalid publication list/);
});
