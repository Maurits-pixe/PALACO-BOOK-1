// Phase 288: canonical bounded history of sampled kernel observations.
// Sampling is not continuous enforcement, a trusted clock, or an OOM test.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {checkCgroupPolicy} from './cgroup-memory-process-isolation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid kernel sample');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing kernel sample field');
  return d.value;
}
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid kernel history digest');return v;}
export function encodeKernelSample(cgroup,elapsedMs,stage){
  const group=own(cgroup,'group'),identity=own(cgroup,'identity');
  if(typeof group!=='string'||group.length>1024||!/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(group)||
    group.split('/').some(s=>s==='.'||s==='..')||typeof identity!=='string'||!/^[0-9]{1,20}:[0-9]{1,20}$/.test(identity))
    throw Error('Invalid kernel sample identity');
  if(!Number.isSafeInteger(elapsedMs)||elapsedMs<0||elapsedMs>10000||!['READY','SAMPLE','DONE'].includes(stage))
    throw Error('Invalid kernel sample timing');
  const values=['memory','swap','tasks','quota','period'].map(k=>own(cgroup,k));
  if(values.some(v=>!Number.isSafeInteger(v)))throw Error('Invalid kernel sample policy');
  const [memory,swap,tasks,quota,period]=values;
  checkCgroupPolicy({memory:String(memory),swap:String(swap),tasks:String(tasks),cpu:quota+' '+period});
  return Object.freeze([stage,elapsedMs,group,identity,...values]);
}
// The caller must obtain observations from the trusted kernel verifier itself.
// This pure commitment helper does not authenticate caller-supplied observations.
export function commitKernelSampleHistory(snapshotDigest,samples){
  hex(snapshotDigest);
  if(types.isProxy(samples)||!Array.isArray(samples)||samples.length<2||samples.length>128)
    throw Error('Invalid kernel history size');
  let head='0'.repeat(64),previous=-1,identity=null,maxGap=0;
  const rows=[];
  for(let i=0;i<samples.length;i++){
    const row=own(samples,String(i));
    if(types.isProxy(row)||!Array.isArray(row)||row.length!==9)throw Error('Invalid kernel history row');
    const [stage,elapsedMs,group,id,memory,swap,tasks,quota,period]=Array.from({length:9},(_,j)=>own(row,String(j)));
    const expected=i===0?'READY':i===samples.length-1?'DONE':'SAMPLE';
    const canonical=encodeKernelSample({group,identity:id,memory,swap,tasks,quota,period},elapsedMs,stage);
    if(stage!==expected||elapsedMs<previous)throw Error('Kernel history order mismatch');
    const current=JSON.stringify(canonical.slice(2));
    if(identity!==null&&current!==identity)throw Error('Kernel history policy changed');
    if(i>0)maxGap=Math.max(maxGap,elapsedMs-previous);
    identity=current;previous=elapsedMs;
    head=sha('PALACO-BOOK1-KERNEL-SAMPLE-V1\0'+JSON.stringify([snapshotDigest,i+1,head,canonical]));
    rows.push(canonical);
  }
  return Object.freeze({digest:head,snapshotDigest,sampleCount:rows.length,maxGapMs:maxGap,
    samples:Object.freeze(rows),coverage:'SAMPLED_OBSERVATIONS_ONLY',continuousMembership:'UNVERIFIED',
    oomEnforcement:'NOT_TESTED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
