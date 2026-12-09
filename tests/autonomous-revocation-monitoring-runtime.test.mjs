import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync,mkdirSync,readFileSync,writeFileSync,unlinkSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {encodeExternalAnchorRegistry} from '../scripts/external-trust-anchor-registry.mjs';
import {encodeRevocationSnapshot} from '../scripts/historical-revocation-continuity.mjs';
import {encodeSignerIndependence} from '../scripts/signer-independence.mjs';
import {encodeAssessorRoster} from '../scripts/assessor-revocation-continuity.mjs';
import {encodeStorageCheckpoint} from '../scripts/storage-rollback-checkpoint.mjs';
import {encodeAnchorFreshness} from '../scripts/external-anchor-freshness.mjs';
import {encodeRevocationFreshness} from '../scripts/external-revocation-freshness.mjs';
import {encodeRegisterObservation,compareRegisterObservations} from '../scripts/independent-split-view-detection.mjs';
import {persistSplitViewIncident} from '../scripts/durable-split-view-incident-quarantine.mjs';
import {verifyRevocationMonitoring} from '../scripts/continuous-revocation-monitoring.mjs';
import {persistMonitoringCycle,resumeMonitoring} from '../scripts/persistent-revocation-monitoring.mjs';
import {processMonitoringInbox,runRevocationMonitoring} from '../scripts/autonomous-revocation-monitoring-runtime.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 286 local inbox polling stops on historical quarantine',async()=>{
  const authority=pair('CUSTODY'),a=pair('CUSTODY'),b=pair('CUSTODY'),clock=pair('TIME'),assessor=pair('CUSTODY');
  const keys=[a.entry,b.entry,clock.entry],registry=encodeExternalAnchorRegistry(1,keys),rd=sha(registry),zero='0'.repeat(64);
  const reg=[registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,sig(registry,authority)];
  const ind=encodeSignerIndependence(rd,1,assessor.entry.fingerprint,'1'.repeat(64),'2'.repeat(64),
    keys.map((e,i)=>({fingerprint:e.fingerprint,controlDomain:String(i+3).repeat(64)})));
  const independence=[ind,sha(ind),sig(ind,assessor),assessor.entry.publicKeyHex,assessor.entry.fingerprint];
  const rp=encodeAssessorRoster(1,zero,rd,[assessor.entry.fingerprint],[]);
  const rn=encodeAssessorRoster(2,sha(rp),rd,[assessor.entry.fingerprint],[]);
  const roster=[rp,sha(rp),rn,sha(rn),sig(rn,authority)];
  const p=encodeRevocationSnapshot(1,zero,rd,[]),n=encodeRevocationSnapshot(2,sha(p),rd,[]);
  const next=encodeRevocationSnapshot(3,sha(n),rd,[]);
  const root=mkdtempSync(join(tmpdir(),'palaco-monitor-'));
  try{
    function make(previous,prev,rev,g,t,nonce,conflict=false){
      const rv=[prev,sha(prev),rev,sig(rev,authority)];
      const storage=encodeStorageCheckpoint(2,rd,sha(rev),zero,zero,a.entry.fingerprint);
      const fresh=encodeAnchorFreshness(sha(storage),2,rd,sha(rev),nonce,t,t+300000,clock.entry.fingerprint);
      const anchor=[fresh,sig(fresh,clock),nonce,t,storage,sha(storage),2,sig(storage,a),...rv,...reg];
      const body=encodeRevocationFreshness(rd,1,sha(rev),g,sha(fresh),nonce,a.entry.fingerprint);
      const proof=[body,sha(body),sig(body,a),sha(rev),g,a.entry.fingerprint];
      const observe=(head,key)=>[head,key.entry.fingerprint,sig(encodeRegisterObservation(rd,1,sha(rev),g,nonce,head,key.entry.fingerprint),key)];
      const observations=[observe(sha(rev),a),observe(conflict?zero:sha(rev),b)];
      const compareArgs=[...observations,reg,rv,independence,roster,sha(rev),g,nonce];
      const comparison=compareRegisterObservations(...compareArgs);
      const pin=conflict?persistSplitViewIncident(root,...compareArgs).storageDigest:'';
      const head=sha('PALACO-BOOK1-REVOCATION-MONITOR-V1\0'+JSON.stringify([1,previous,sha(body),comparison.digest,t,pin]));
      return {entry:[previous,proof,anchor,observations,independence,roster,pin],head};
    }
    const now=Date.now()-1000;
    const first=make(zero,p,n,2,now,'a'.repeat(64),true);
    const store=join(root,'checkpoints');mkdirSync(store);
    const inbox=join(root,'inbox.json');
    const data={pins:[],entries:[first.entry],head:first.head,trustedNow:now};
    writeFileSync(inbox,JSON.stringify(data));
    const result=await runRevocationMonitoring(store,root,inbox,{cycles:2,intervalMs:100,maxAge:300000});
    assert.equal(result.completed,1);
    assert.equal(result.stopReason,'QUARANTINE');
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.throws(()=>processMonitoringInbox(store,root,inbox),/EEXIST/);
    const saved={...data,pins:[result.checkpoint]};
    writeFileSync(inbox,JSON.stringify(saved));
    assert.equal(processMonitoringInbox(store,root,inbox).digest,result.checkpoint);
    writeFileSync(inbox,JSON.stringify({...saved,trustedNow:Date.now()+60000}));
    assert.throws(()=>processMonitoringInbox(store,root,inbox),/stale or future/);
    writeFileSync(inbox,JSON.stringify({...saved,trustedNow:now-300000}));
    assert.throws(()=>processMonitoringInbox(store,root,inbox),/stale or future/);
    writeFileSync(inbox,JSON.stringify({...saved,pins:[zero,zero]}));
    assert.throws(()=>processMonitoringInbox(store,root,inbox),/succession mismatch/);
    await assert.rejects(runRevocationMonitoring(store,root,inbox,{cycles:33,intervalMs:100,maxAge:300000}),/Invalid runtime bound/);
    await assert.rejects(runRevocationMonitoring(store,root,inbox,{cycles:1,intervalMs:0,maxAge:300000}),/Invalid runtime bound/);
    unlinkSync(inbox);symlinkSync(join(store,'1.monitor-checkpoint'),inbox);
    assert.throws(()=>processMonitoringInbox(store,root,inbox));
  }finally{rmSync(root,{recursive:true,force:true});}
});
