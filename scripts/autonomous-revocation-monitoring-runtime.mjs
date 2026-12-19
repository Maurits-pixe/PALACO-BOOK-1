// Phase 286: bounded autonomous polling of a trusted local evidence inbox.
// External pins and time must arrive from the trusted producer; no self-issued trust.
import {openSync,readSync,closeSync,fstatSync,constants,realpathSync} from 'node:fs';
import {types} from 'node:util';
import {setTimeout as delay} from 'node:timers/promises';
import {persistMonitoringCycle,resumeMonitoring} from './persistent-revocation-monitoring.mjs';
const MAX=8*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid runtime pin');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid runtime input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing runtime field');
  return d.value;
}
function bounded(v,min,max){if(!Number.isSafeInteger(v)||v<min||v>max)throw Error('Invalid runtime bound');return v;}
function readInbox(path){
  if(typeof path!=='string'||!path.length||path.length>4096||path.includes('\0'))throw Error('Invalid inbox path');
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw Error('Unsupported runtime filesystem');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size<1n||before.size>BigInt(MAX))throw Error('Invalid runtime inbox size');
    const data=Buffer.alloc(Number(before.size)+1);let n=0;
    while(n<data.length){const got=readSync(fd,data,n,data.length-n,null);if(!got)break;n+=got;}
    const after=fstatSync(fd,{bigint:true});
    if(BigInt(n)!==before.size||before.size!==after.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs)
      throw Error('Runtime inbox changed');
    const bytes=data.subarray(0,n),text=bytes.toString('utf8');
    if(!Buffer.from(text).equals(bytes))throw Error('Invalid runtime inbox encoding');
    return JSON.parse(text);
  }finally{closeSync(fd);}
}
// The trusted producer provides complete signed evidence and external checkpoint pins.
// The local clock is only a freshness guard; clock authenticity remains unverified.
export function processMonitoringInbox(directory,incidentDirectory,inbox,maxAge=300000){
  bounded(maxAge,1,300000);
  const a=readInbox(inbox),pins=own(a,'pins'),entries=own(a,'entries'),head=hex(own(a,'head'));
  const now=Date.now(),issued=bounded(own(a,'trustedNow'),0,Number.MAX_SAFE_INTEGER);
  if(issued>now||now-issued>=maxAge)throw Error('Runtime inbox stale or future');
  if(!Array.isArray(pins)||pins.length>32||!Array.isArray(entries)||entries.length<1||entries.length>32)
    throw Error('Invalid runtime history coverage');
  pins.forEach(hex);
  let result;
  if(entries.length===pins.length){
    result=resumeMonitoring(directory,incidentDirectory,pins,entries,head,now,maxAge);
  }else if(entries.length===pins.length+1){
    result=persistMonitoringCycle(directory,incidentDirectory,pins,entries,head,now,maxAge);
  }else throw Error('Runtime history succession mismatch');
  return Object.freeze({...result,runtime:'LOCAL_INBOX_VERIFIED',clockTrust:'UNVERIFIED',
    externalPublication:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Stops on any error or quarantine, never retries a failed write or silently removes locks.
// Each subsequent cycle requires the producer to retain and supply the previous digest.
export async function runRevocationMonitoring(directory,incidentDirectory,inbox,options){
  const count=bounded(own(options,'cycles'),1,32),interval=bounded(own(options,'intervalMs'),100,60000),
    maxAge=bounded(own(options,'maxAge'),1,300000);
  const store=realpathSync(directory),incidents=realpathSync(incidentDirectory);
  if(store===incidents)throw Error('Runtime directories must be distinct');
  let last=null,completed=0;
  for(let i=0;i<count;i++){
    const current=processMonitoringInbox(store,incidents,inbox,maxAge);
    if(last&&(current.sequence<last.sequence||current.sequence>last.sequence+1||
      (current.sequence===last.sequence&&current.digest!==last.digest)||
      (current.sequence===last.sequence+1&&current.previous!==last.digest)))
      throw Error('Runtime checkpoint continuity mismatch');
    last=current;completed++;
    if(current.disposition==='QUARANTINE_REQUIRED')break;
    if(i+1<count)await delay(interval);
  }
  return Object.freeze({completed,checkpoint:last.digest,sequence:last.sequence,
    disposition:last.disposition,stopReason:last.disposition==='QUARANTINE_REQUIRED'?'QUARANTINE':'CYCLE_LIMIT',
    scheduler:'BOUNDED_LOCAL_POLLING',globalLatestState:'UNVERIFIED',clockTrust:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
