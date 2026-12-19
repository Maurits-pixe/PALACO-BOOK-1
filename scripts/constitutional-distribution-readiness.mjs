// Phase 299: read-only distribution readiness, replaying original offline evidence.
// All pins must be obtained independently; no release or recovery authority.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {verifyOfflineRuntimeIdentity} from './independent-offline-runtime-verification.mjs';
import {verifyDeviceSynchronization} from './cross-device-evidence-synchronization.mjs';
import {simulateIndependentRecovery} from './independent-recovery-simulation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['TRUSTED_EXTERNAL_PINS','DEPENDENCY_CLOSURE','LOADED_RUNTIME_ATTESTATION',
  'PHYSICAL_DEVICE_AND_TRANSPORT','GLOBAL_REPLAY_PROTECTION','ATOMIC_STORAGE_AND_POWER_LOSS',
  'PLATFORM_CERTIFICATION','RELEASE_AUTHORIZATION']);
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid readiness digest');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid readiness input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing readiness field');return d.value;
}
function capture(input){
  let bytes=0,nodes=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>200000||depth>16)throw Error('Readiness complexity limit');
    if(typeof v==='string'){
      if(v.length>12582912)throw Error('Readiness field limit');
      bytes+=Buffer.byteLength(v);if(bytes>50331648)throw Error('Readiness byte budget');return v;
    }
    if(v===null||Number.isSafeInteger(v))return v;
    if(!Array.isArray(v)||types.isProxy(v)||active.has(v)||v.length>10000||Reflect.ownKeys(v).length!==v.length+1)
      throw Error('Invalid readiness array');
    active.add(v);const result=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    active.delete(v);return Object.freeze(result);
  }
  return visit(input,0);
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid readiness tuple');return v;}
// Pure report composition; it cannot authenticate detached reports.
export function encodeDistributionReadiness(context,runtime,sync,recovery){
  hex(context);
  const fields=[[runtime,['digest','releaseDigest','sourceDigest','manifestDigest','runtimeDigest']],
    [sync,['digest','transferHead','acknowledgementHead','context','destination']],
    [recovery,['digest','intentDigest','observedDigest','originalDigest','proposedDigest']]];
  for(const [proof,keys] of fields)for(const k of keys)hex(own(proof,k));
  for(const proof of [runtime,sync,recovery])
    if(own(proof,'governance')!=='HOLD'||own(proof,'authorization')!=='DENY'||own(proof,'recoveryExecution')!=='BLOCKED')
      throw Error('Readiness governance mismatch');
  if(sync.context!==context)throw Error('Readiness context mismatch');
  if(runtime.integrity!=='PINNED_EXECUTABLE_BYTES_MATCH'||sync.recipientPossession!=='SIGNED_CHALLENGE_VERIFIED'||
    recovery.operationalWrites!=='NOT_PERFORMED'||recovery.lockRelease!=='NOT_PERFORMED')
    throw Error('Readiness verification status mismatch');
  if(!['QUARANTINE_REQUIRED','COMPLETION_CONSISTENT_AT_OBSERVATION'].includes(recovery.disposition))
    throw Error('Invalid readiness recovery disposition');
  const disposition=recovery.disposition==='QUARANTINE_REQUIRED'?'QUARANTINE_REQUIRED':'REVIEW_ONLY';
  return JSON.stringify([1,context,runtime.digest,runtime.releaseDigest,runtime.sourceDigest,runtime.manifestDigest,
    runtime.runtimeDigest,sync.digest,sync.transferHead,sync.acknowledgementHead,recovery.digest,disposition,OPEN,'DRAFT','HOLD','DENY','BLOCKED']);
}
// Fixed tuple: context, original runtime inputs, original synchronization inputs,
// original recovery inputs, independently retained expected readiness digest.
// Transfer context and recovery context must equal the original release context.
export function verifyConstitutionalDistributionReadiness(input){
  const [context,runtimeInputs,syncInputs,recoveryInputs,pin]=tuple(capture(input),5);
  hex(context);hex(pin);
  const r=tuple(runtimeInputs,8),s=tuple(syncInputs,5),c=tuple(recoveryInputs,9);
  const release=tuple(r[6],8),source=tuple(r[7],5),distribution=tuple(source[4],8),transfer=tuple(s[0],7);
  if(release[4]!==context||transfer[3]!==context||c[4]!==context||
    release[3]!==distribution[2])throw Error('Readiness original context or generation mismatch');
  const runtime=verifyOfflineRuntimeIdentity(...r);
  const sync=verifyDeviceSynchronization(...s);
  const recovery=simulateIndependentRecovery(...c);
  const encoded=encodeDistributionReadiness(context,runtime,sync,recovery);
  // Reobserve the mutable local state and runtime before returning a report.
  if(verifyOfflineRuntimeIdentity(...r).digest!==runtime.digest||
    simulateIndependentRecovery(...c).digest!==recovery.digest)throw Error('Readiness final replay mismatch');
  const digest=sha('PALACO-BOOK1-DISTRIBUTION-READINESS-V1\0'+encoded);
  if(digest!==pin)throw Error('Readiness external commitment mismatch');
  return Object.freeze({encoded,digest,context,releaseDigest:runtime.releaseDigest,sourceDigest:runtime.sourceDigest,
    manifestDigest:runtime.manifestDigest,runtimeIdentityDigest:runtime.digest,synchronizationDigest:sync.digest,
    recoveryDigest:recovery.digest,disposition:recovery.disposition==='QUARANTINE_REQUIRED'?'QUARANTINE_REQUIRED':'REVIEW_ONLY',
    openConditions:OPEN,distributionReadiness:'TECHNICAL_REVIEW_ONLY',certification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
