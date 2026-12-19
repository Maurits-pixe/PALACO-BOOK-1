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
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 276 persists monitoring checkpoints and verifies anchored restart',()=>{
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
    const first=make(zero,p,n,2,1000,'a'.repeat(64),true);
    const second=make(first.head,n,next,3,2000,'b'.repeat(64));
    const store=join(root,'checkpoints');mkdirSync(store);
    const entries=[first.entry,second.entry];
    const c1=persistMonitoringCycle(store,root,[],[first.entry],first.head,1000);
    assert.equal(c1.sequence,1);
    assert.equal(c1.disposition,'QUARANTINE_REQUIRED');
    assert.equal(resumeMonitoring(store,root,[c1.digest],[first.entry],first.head,1500).restart,'VERIFIED_AGAINST_SUPPLIED_PINS');
    assert.throws(()=>persistMonitoringCycle(store,root,[],[first.entry],first.head,1000),/EEXIST/);
    const c2=persistMonitoringCycle(store,root,[c1.digest],entries,second.head,2000);
    const pins=[c1.digest,c2.digest];
    const resume=(p=pins,e=entries,h=second.head,t=2500,age=300000)=>resumeMonitoring(store,root,p,e,h,t,age);
    assert.equal(c2.previous,c1.digest);
    assert.equal(resume().sequence,2);
    assert.equal(resume().disposition,'QUARANTINE_REQUIRED');
    assert.equal(resume().authorization,'DENY');
    assert.equal(resume().scheduler,'CALLER_DRIVEN');
    assert.throws(()=>resume([]),/Missing external/);
    assert.throws(()=>resume([c1.digest]),/restart continuity mismatch/);
    assert.throws(()=>resume([zero,c2.digest]),/anchor mismatch/);
    assert.throws(()=>resume(pins,entries,second.head,302000),/Stale monitoring/);
    assert.throws(()=>resume(pins,entries,second.head,1999),/Future monitoring/);
    assert.throws(()=>persistMonitoringCycle(store,root,[c1.digest],entries,second.head,2000,200000),/cycle continuity mismatch/);
    assert.throws(()=>persistMonitoringCycle(store,root,[c1.digest],entries,second.head,2000),/EEXIST/);
    const target=join(store,'2.monitor-checkpoint'),bytes=readFileSync(target);
    unlinkSync(target);assert.throws(()=>resume(),/ENOENT/);
    writeFileSync(target,bytes);assert.equal(resume().sequence,2);
    writeFileSync(target,Buffer.alloc(bytes.length,65));assert.throws(()=>resume(),/anchor mismatch/);
    unlinkSync(target);symlinkSync(join(store,'1.monitor-checkpoint'),target);assert.throws(()=>resume());
  }finally{rmSync(root,{recursive:true,force:true});}
});
