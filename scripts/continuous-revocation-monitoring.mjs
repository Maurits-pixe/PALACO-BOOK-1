// Phase 267: bounded monitoring replay against an external head, not a live scheduler.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {verifyRevocationFreshness} from './external-revocation-freshness.mjs';
import {compareRegisterObservations} from './independent-split-view-detection.mjs';
import {readSplitViewIncident} from './durable-split-view-incident-quarantine.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64);
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid monitoring digest');return v;}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw Error('Invalid monitoring list');
  return Array.from({length:v.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid monitoring entry');
    return d.value;
  });
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw Error('Invalid monitoring tuple');return a;}
function time(v){if(!Number.isSafeInteger(v)||v<0)throw Error('Invalid monitoring time');return v;}
// Each row commits the original freshness proof, the comparison and its observation time.
// Conflicts require an externally pinned durable incident; matching heads must equal revocation.
export function verifyRevocationMonitoring(directory,entries,expectedHead,trustedNow,maxAge=300000){
  hex(expectedHead);time(trustedNow);
  if(!Number.isSafeInteger(maxAge)||maxAge<1||maxAge>300000)throw Error('Invalid monitoring age');
  let budget=0;
  function primitive(v){
    if(Number.isSafeInteger(v))return v;
    if(typeof v!=='string'||v.length>720000)throw Error('Invalid monitoring primitive');
    budget+=Buffer.byteLength(v);if(budget>8*1024*1024)throw Error('Monitoring input budget exceeded');
    return v;
  }
  const row=(v,n)=>tuple(v,n).map(primitive);
  // [previousMonitorHead, freshness args(6), anchor args(18), observations(2),
  // independence args(5), assessor roster(5), incident storage pin or empty string]
  const captured=list(entries,32).map(v=>{
    const a=tuple(v,7);
    return [hex(a[0]),row(a[1],6),row(a[2],18),tuple(a[3],2).map(x=>row(x,3)),
      row(a[4],5),row(a[5],5),primitive(a[6])];
  });
  if(!captured.length)throw Error('Missing monitoring observations');
  let head=ZERO,prior=null,quarantine=false;
  const nonces=new Set(),reports=[];
  for(const [previous,proof,anchor,observations,ind,roster,incidentPin] of captured){
    if(previous!==head)throw Error('Monitoring predecessor mismatch');
    const fresh=verifyRevocationFreshness(...proof,anchor),observedAt=time(anchor[3]);
    if(observedAt>trustedNow)throw Error('Future monitoring observation');
    if(nonces.has(fresh.nonce))throw Error('Duplicate monitoring nonce');
    nonces.add(fresh.nonce);
    if(prior){
      if(observedAt<=prior.time||observedAt-prior.time>maxAge)throw Error('Monitoring time continuity mismatch');
      if(fresh.registryDigest!==prior.registry)throw Error('Monitoring registry rotation unsupported');
      if(fresh.generation===prior.generation){
        if(fresh.revocationDigest!==prior.revocation)throw Error('Conflicting monitoring generation');
      }else if(fresh.generation!==prior.generation+1||anchor[9]!==prior.revocation)
        throw Error('Monitoring revocation succession mismatch');
    }
    const compare=compareRegisterObservations(...observations,anchor.slice(12),anchor.slice(8,12),ind,roster,
      fresh.revocationDigest,fresh.generation,fresh.nonce);
    if(compare.disposition==='QUARANTINE_REQUIRED'){
      readSplitViewIncident(directory,compare.digest,hex(incidentPin));
      quarantine=true;
    }else{
      if(incidentPin!==''||observations.some(o=>o[0]!==fresh.revocationDigest))throw Error('Monitoring observation anchor mismatch');
    }
    head=sha('PALACO-BOOK1-REVOCATION-MONITOR-V1\0'+JSON.stringify([1,head,fresh.digest,compare.digest,observedAt,incidentPin]));
    prior={time:observedAt,registry:fresh.registryDigest,generation:fresh.generation,revocation:fresh.revocationDigest};
    reports.push(Object.freeze({head,generation:fresh.generation,observedAt,comparison:compare.digest}));
  }
  if(trustedNow-prior.time>=maxAge)throw Error('Stale monitoring history');
  // Recheck the latest freshness proof at the supplied current time, not just historical time.
  const last=captured[captured.length-1],latest=[...last[2]];latest[3]=trustedNow;
  verifyRevocationFreshness(...last[1],latest);
  if(head!==expectedHead)throw Error('Monitoring external head mismatch');
  return Object.freeze({head,count:reports.length,reports:Object.freeze(reports),generation:prior.generation,
    disposition:quarantine?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',continuity:'VERIFIED_AGAINST_SUPPLIED_HEAD',
    scheduler:'NOT_IMPLEMENTED',globalLatestState:'UNVERIFIED',clockTrust:'UNVERIFIED',externalCustody:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
