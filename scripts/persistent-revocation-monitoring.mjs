import {withSharedEvidenceWriter,assertPublicationAbsent} from './shared-evidence-writer-protocol.mjs';
// Phase 276: durable monitoring checkpoints, externally anchored restart.
// No network polling or autonomous authorization. All writers must share a trusted root.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {realpathSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,mkdtempSync,rmSync,fstatSync,readSync,constants} from 'node:fs';
import {join} from 'node:path';
import {verifyRevocationMonitoring} from './continuous-revocation-monitoring.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64),DOMAIN='PALACO-BOOK1-MONITOR-CHECKPOINT-V1\n';
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid monitor checkpoint digest');return v;}
function time(v){if(!Number.isSafeInteger(v)||v<0)throw Error('Invalid monitor checkpoint time');return v;}
function generation(v){if(!Number.isSafeInteger(v)||v<1||v>32)throw Error('Invalid monitor checkpoint generation');return v;}
function encode(seq,previous,head,count,observedAt,checkedAt,maxAge,disposition){
  generation(seq);generation(count);hex(previous);hex(head);time(observedAt);time(checkedAt);
  if(!Number.isSafeInteger(maxAge)||maxAge<1||maxAge>300000||checkedAt<observedAt||checkedAt-observedAt>=maxAge)
    throw Error('Invalid monitor checkpoint window');
  if(!['QUARANTINE_REQUIRED','NO_CONFLICT_OBSERVED'].includes(disposition))throw Error('Invalid monitor checkpoint disposition');
  return DOMAIN+JSON.stringify([1,seq,previous,head,count,observedAt,checkedAt,maxAge,disposition]);
}
function result(body){
  const v=JSON.parse(body.slice(DOMAIN.length));
  return Object.freeze({digest:sha(body),sequence:v[1],previous:v[2],head:v[3],count:v[4],observedAt:v[5],
    checkedAt:v[6],maxAge:v[7],disposition:v[8],externalCustody:'UNVERIFIED',
    scheduler:'CALLER_DRIVEN',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
function read(root,seq,pin){
  generation(seq);hex(pin);
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw Error('Unsupported monitor checkpoint inspection');
  const fd=openSync(join(root,seq+'.monitor-checkpoint'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let body;
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size<1n||before.size>2048n)throw Error('Invalid monitor checkpoint file');
    const buf=Buffer.alloc(Number(before.size)+1);let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd,{bigint:true});
    if(BigInt(used)!==before.size||before.size!==after.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs)
      throw Error('Monitor checkpoint changed');
    const raw=buf.subarray(0,used);body=raw.toString('utf8');
    if(!Buffer.from(body).equals(raw))throw Error('Invalid monitor checkpoint encoding');
  }finally{closeSync(fd);}
  if(sha(body)!==pin||!body.startsWith(DOMAIN))throw Error('Monitor checkpoint anchor mismatch');
  const v=JSON.parse(body.slice(DOMAIN.length));
  if(!Array.isArray(v)||v.length!==9||v[0]!==1||v[1]!==seq||encode(...v.slice(1))!==body)throw Error('Noncanonical monitor checkpoint');
  return result(body);
}
function pinnedHistory(root,pins){
  if(types.isProxy(pins)||!Array.isArray(pins)||pins.length>32)throw Error('Invalid monitor checkpoint pins');
  let previous=ZERO,prior=null;
  for(let i=0;i<pins.length;i++){
    const d=Object.getOwnPropertyDescriptor(pins,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid monitor checkpoint pin');
    const current=read(root,i+1,hex(d.value));
    if(current.previous!==previous||(!prior&&current.count!==1)||
      (prior&&(current.count!==prior.count+1||current.observedAt<=prior.observedAt||current.checkedAt<prior.checkedAt||
      current.checkedAt-prior.checkedAt>=prior.maxAge||current.maxAge!==prior.maxAge||
      (prior.disposition==='QUARANTINE_REQUIRED'&&current.disposition!=='QUARANTINE_REQUIRED'))))
      throw Error('Monitor checkpoint succession mismatch');
    previous=current.digest;prior=current;
  }
  return prior;
}
// A fresh checkpoint is published only after full phase 267 replay, with its
// prefix bound to the previously anchored monitoring head. A gap requires review.
export function persistMonitoringCycle(directory,incidentDirectory,pins,entries,expectedHead,trustedNow,maxAge=300000){
  let seq,body;
  return withSharedEvidenceWriter(directory,'MONITOR_CHECKPOINT',root=>{
  const stage=mkdtempSync(join(root,'.palaco-monitor-')),temp=join(stage,'checkpoint');
  try{
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,join(root,seq+'.monitor-checkpoint'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    return result(body);
  }finally{rmSync(stage,{recursive:true,force:true});}
  },root=>{
  const prior=pinnedHistory(root,pins);
  const report=verifyRevocationMonitoring(incidentDirectory,entries,expectedHead,trustedNow,maxAge);
  if(report.count!==(prior?prior.count+1:1))throw Error('Monitor checkpoint count mismatch');
  const last=report.reports[report.count-1];
  if(prior&&(report.reports[prior.count-1].head!==prior.head||trustedNow<prior.checkedAt||
    trustedNow-prior.checkedAt>=prior.maxAge||maxAge!==prior.maxAge||
    (prior.disposition==='QUARANTINE_REQUIRED'&&report.disposition!=='QUARANTINE_REQUIRED')))
    throw Error('Monitoring cycle continuity mismatch');
  seq=prior?prior.sequence+1:1;
  body=encode(seq,prior?prior.digest:ZERO,report.head,report.count,last.observedAt,trustedNow,maxAge,report.disposition);
  assertPublicationAbsent(root,seq+'.monitor-checkpoint');
  });
}
// Restart requires externally retained exact pins and replay of original evidence.
// Never infer trusted state from the newest local filename.
export function resumeMonitoring(directory,incidentDirectory,pins,entries,expectedHead,trustedNow,maxAge=300000){
  const prior=pinnedHistory(realpathSync(directory),pins);
  if(!prior)throw Error('Missing external monitoring checkpoint');
  const report=verifyRevocationMonitoring(incidentDirectory,entries,expectedHead,trustedNow,maxAge);
  if(prior.head!==report.head||prior.count!==report.count||prior.disposition!==report.disposition||
    prior.observedAt!==report.reports[report.count-1].observedAt||maxAge!==prior.maxAge||
    trustedNow<prior.checkedAt||trustedNow-prior.checkedAt>=prior.maxAge)throw Error('Monitoring restart continuity mismatch');
  return Object.freeze({...prior,restart:'VERIFIED_AGAINST_SUPPLIED_PINS',globalLatestState:'UNVERIFIED'});
}
