import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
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
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const sig=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 267 replays bounded monitoring continuity and preserves historical conflict verdicts',()=>{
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
    const entries=[first.entry,second.entry],check=(rows=entries,head=second.head,now=2500,age=300000)=>verifyRevocationMonitoring(root,rows,head,now,age);
    const report=check();
    assert.equal(report.count,2);
    assert.equal(report.generation,3);
    assert.equal(report.disposition,'QUARANTINE_REQUIRED');
    assert.equal(report.authorization,'DENY');
    assert.equal(report.scheduler,'NOT_IMPLEMENTED');
    assert.throws(()=>check([],zero),/Missing monitoring/);
    assert.throws(()=>check(entries,zero),/external head mismatch/);
    assert.throws(()=>check([second.entry],second.head),/predecessor mismatch/);
    assert.throws(()=>check(entries,second.head,1500),/Future monitoring/);
    assert.throws(()=>check(entries,second.head,302000),/Stale monitoring/);
    assert.throws(()=>check(entries,second.head,2500,999),/time continuity mismatch/);
    const missing=[...first.entry];missing[6]=zero;
    assert.throws(()=>check([missing,second.entry]));
    const replay=make(first.head,p,n,2,2000,'a'.repeat(64));
    assert.throws(()=>check([first.entry,replay.entry],replay.head),/Duplicate monitoring nonce/);
    const skipped=encodeRevocationSnapshot(4,sha(next),rd,[]);
    const jump=make(first.head,next,skipped,4,2000,'c'.repeat(64));
    assert.throws(()=>check([first.entry,jump.entry],jump.head),/succession mismatch/);
    assert.throws(()=>check(new Proxy(entries,{})),/Invalid monitoring list/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
