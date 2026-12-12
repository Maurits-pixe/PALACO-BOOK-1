// Phase 280: replay IX extensions against original VIII inputs, not detached success flags.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceVIII} from './integrated-constitutional-assurance-viii.mjs';
import {verifyExternalCustodyHistory} from './independent-external-trust-anchor-custody.mjs';
import {verifyNonceTemporalPrecedence} from './nonce-issuance-temporal-precedence.mjs';
import {verifyCIAttemptArtifactBinding} from './signed-ci-attempt-artifact-binding.mjs';
import {verifyIndependentCrashReproduction} from './independent-crash-evidence-reproduction.mjs';
import {resumeMonitoring} from './persistent-revocation-monitoring.mjs';
import {verifyCoordinatedSnapshot} from './coordinated-evidence-snapshot.mjs';
import {verifyIndependentlyObservedCgroup} from './independent-cgroup-enforcement.mjs';
import {checkCgroupPolicy} from './cgroup-memory-process-isolation.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['EXTERNAL_CUSTODY_AND_CLOCK','ORGANIZATIONAL_INDEPENDENCE','LEGACY_FRESHNESS_SIGNING_ORDER',
  'PROVIDER_NATIVE_ATTEMPT_BINDING','EXACT_CRASH_SOURCE_COMMIT_AND_POWER_LOSS','LIVE_MONITORING_AND_GLOBAL_FRESHNESS',
  'UNIVERSAL_WRITER_PARTICIPATION_AND_ATOMICITY','CONTINUOUS_CGROUP_MEMBERSHIP_AND_OOM',
  'PLATFORM_CERTIFICATION','CONSTITUTIONAL_AUTHORIZATION']);
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid IX input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing IX field');
  return d.value;
}
function capture(input){
  let bytes=0,nodes=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>200000||depth>16)throw Error('IX complexity limit');
    if(typeof v==='string'){
      if(v.length>12582912)throw Error('IX field limit');
      bytes+=Buffer.byteLength(v);if(bytes>50331648)throw Error('IX byte budget');return v;
    }
    if(Number.isSafeInteger(v)||v===null||typeof v==='boolean')return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid IX input');
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>10000||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid IX array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v)))throw Error('Invalid IX object');
      const keys=Reflect.ownKeys(v);
      if(keys.length>64)throw Error('IX key limit');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))throw Error('Invalid IX key');
        bytes+=Buffer.byteLength(k);if(bytes>50331648)throw Error('IX byte budget');
      }
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid IX tuple');return v;}
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid IX digest');return v;}
// Phase 281: bind actual observed policy, not only the snapshot digest.
// Pure encoding helper; authenticity requires the original worker replay.
export function encodeIXWorkerEvidence(worker,group){
  const c=own(worker,'cgroup');
  const g=own(c,'group'),identity=own(c,'identity');
  if(typeof group!=='string'||group.length>1024||g!==group||
    !/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(g)||g.split('/').some(s=>s==='.'||s==='..')||
    typeof identity!=='string'||!/^[0-9]{1,20}:[0-9]{1,20}$/.test(identity))throw Error('IX worker identity mismatch');
  const nums=['memory','swap','tasks','quota','period'].map(k=>own(c,k));
  if(nums.some(v=>!Number.isSafeInteger(v)))throw Error('Invalid IX worker policy');
  const [memory,swap,tasks,quota,period]=nums;
  checkCgroupPolicy({memory:String(memory),swap:String(swap),tasks:String(tasks),cpu:quota+' '+period});
  const count=own(worker,'fileCount'),budget=own(worker,'bytesReadBudget');
  if(!Number.isSafeInteger(count)||count<0||count>30000||!Number.isSafeInteger(budget)||budget<0||budget>67108864)
    throw Error('Invalid IX worker counters');
  const fields=['workerMembership','resourcePolicy','continuousMembership','oomEnforcement','sandbox','governance','authorization','recoveryExecution'];
  const values=fields.map(k=>own(worker,k));
  if(JSON.stringify(values)!==JSON.stringify(['PARENT_OBSERVED_AT_TWO_RENDEZVOUS','KERNEL_CONFIGURED_LIMITS_OBSERVED',
    'UNVERIFIED','NOT_TESTED','NOT_ESTABLISHED','HOLD','DENY','BLOCKED']))throw Error('IX worker status mismatch');
  return JSON.stringify([1,hex(own(worker,'digest')),g,identity,...nums,count,budget,...values]);
}
// Pure cross-check, not evidence authentication. Called only after original replay.
export function checkIXContinuity(expected,temporal,attempt,crash,monitor,snapshot,worker){
  if(temporal.nonce!==expected.nonce||temporal.issuanceDigest!==expected.issuanceDigest||
    temporal.freshnessDigest!==expected.freshnessDigest)throw Error('IX temporal binding mismatch');
  if(attempt.provenanceDigest!==expected.provenanceDigest||attempt.artifactDigest!==expected.artifactDigest||
    attempt.commit!==expected.commit||crash.originalCommit!==expected.commit||
    crash.attestationDigest!==expected.crashDigest||crash.reportDigest!==expected.artifactDigest)
    throw Error('IX crash attempt binding mismatch');
  if(monitor.head!==expected.monitoringHead)throw Error('IX monitoring binding mismatch');
  if(snapshot.digest!==expected.snapshotDigest||worker.digest!==expected.snapshotDigest)
    throw Error('IX snapshot binding mismatch');
}
// Phase 311: bind the roster commitment, not the signer key material.
export function deriveIXCustodyAnchors(input,original,attemptProof){
  const a=capture(input),op=own(a,'operational'),base=own(op,'base');
  const anchors=[['REGISTRY',tuple(own(base,'registry'),6)[1]],['REVOCATION',tuple(own(a,'revocationFreshness'),6)[3]],
    ['ASSESSOR_ROSTER',tuple(own(op,'roster'),5)[1]],['NONCE_HISTORY',own(original,'nonceHistoryDigest')],
    ['MONITORING_HEAD',own(original,'monitoringHead')],['CI_PROVENANCE',own(attemptProof,'provenanceDigest')],
    ['PORTABLE_BUNDLE',own(original,'portableDigest')],['ASSURANCE',own(original,'digest')]];
  return Object.freeze(anchors.map(([kind,digest])=>Object.freeze([kind,hex(digest)])));
}
export async function buildIntegratedAssuranceIX(evidence,issuance,nonceDirectory,incidentDirectory,monitorDirectory,coordinator,input,spkiPin,token=''){
  const a=capture(input),viii=own(a,'viii'),vii=own(viii,'vii'),op=own(vii,'operational'),base=own(op,'base');
  for(const p of [evidence,issuance,nonceDirectory,incidentDirectory,monitorDirectory,coordinator])
    if(typeof p!=='string'||!p.length||p.length>4096||p.includes('\0'))throw Error('Invalid IX root');
  const custody=tuple(own(a,'custody'),5),temporal=tuple(own(a,'temporal'),2),attempt=tuple(own(a,'attempt'),6);
  const monitoringPins=own(a,'monitoringPins'),crash=tuple(own(vii,'crash'),10),history=tuple(own(viii,'nonceHistory'),9);
  const freshness=tuple(own(op,'freshness'),4),monitor=tuple(own(viii,'monitoring'),4);
  if(!Array.isArray(history[0])||!Array.isArray(history[1])||history[0].length!==history[1].length||history[0].length>64)
    throw Error('IX nonce coverage mismatch');
  const matches=history[0].map((r,i)=>[tuple(r,4),tuple(history[1][i],6)]).filter(([r])=>r[0]===freshness[2]);
  if(matches.length!==1)throw Error('IX nonce binding mismatch');
  const [row,issued]=matches[0];
  const anchor=[...freshness,...tuple(base.storage,4),...tuple(base.revocation,4),...tuple(base.registry,6)];
  const original=await buildIntegratedAssuranceVIII(evidence,issuance,nonceDirectory,incidentDirectory,viii,spkiPin,token);
  const t=verifyNonceTemporalPrecedence(issued.slice(0,4),anchor,...temporal);
  const attemptProof=verifyCIAttemptArtifactBinding(...attempt,...crash.slice(5));
  const reproduced=verifyIndependentCrashReproduction(viii.crashReport,...crash);
  const resumed=resumeMonitoring(monitorDirectory,incidentDirectory,monitoringPins,...monitor);
  const snapshot=verifyCoordinatedSnapshot(coordinator,evidence,issuance,op.snapshotDigest);
  const worker=await verifyIndependentlyObservedCgroup(evidence,issuance,op.snapshotDigest,viii.cgroup);
  checkIXContinuity({nonce:freshness[2],issuanceDigest:row[1],freshnessDigest:sha(freshness[0]),
    provenanceDigest:crash[8].provenanceDigest,artifactDigest:crash[8].artifactDigest,commit:vii.expectedCommit,
    crashDigest:crash[1],monitoringHead:original.monitoringHead,snapshotDigest:op.snapshotDigest},
    t,attemptProof,reproduced,resumed,snapshot,worker);
  const anchors=deriveIXCustodyAnchors(vii,original,attemptProof);
  const external=verifyExternalCustodyHistory(...custody,anchors);
  const workerEvidence=encodeIXWorkerEvidence(worker,viii.cgroup);
  const workerDigest=sha('PALACO-BOOK1-IX-WORKER-EVIDENCE-V1\0'+workerEvidence);
  const final=await buildIntegratedAssuranceVIII(evidence,issuance,nonceDirectory,incidentDirectory,viii,spkiPin,token);
  if(final.digest!==original.digest)throw Error('IX base continuity mismatch');
  verifyCoordinatedSnapshot(coordinator,evidence,issuance,op.snapshotDigest);
  const finalWorker=await verifyIndependentlyObservedCgroup(evidence,issuance,op.snapshotDigest,viii.cgroup);
  if(encodeIXWorkerEvidence(finalWorker,viii.cgroup)!==workerEvidence)throw Error('IX worker evidence changed');
  const finalMonitor=resumeMonitoring(monitorDirectory,incidentDirectory,monitoringPins,...monitor);
  if(finalMonitor.digest!==resumed.digest)throw Error('IX monitoring checkpoint changed');
  const disposition=original.disposition==='QUARANTINE_REQUIRED'||resumed.disposition==='QUARANTINE_REQUIRED'?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED';
  const encoded=JSON.stringify([2,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_IX',original.digest,external.digest,t.digest,
    attemptProof.digest,reproduced.digest,resumed.digest,snapshot.digest,workerDigest,disposition,OPEN,'DRAFT','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-IX-V2\0'+encoded),
    baseDigest:original.digest,custodyDigest:external.digest,temporalDigest:t.digest,attemptDigest:attemptProof.digest,
    crashReproductionDigest:reproduced.digest,monitorCheckpointDigest:resumed.digest,snapshotDigest:snapshot.digest,
    workerEvidenceDigest:workerDigest,disposition,platformMatrix:'NOT_VERIFIED_BY_THIS_REPORT',openConditions:OPEN,
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export async function reverifyIntegratedAssuranceIX(encoded,pin,...args){
  hex(pin);
  if(typeof encoded!=='string'||encoded.length>100000||sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-IX-V2\0'+encoded)!==pin)
    throw Error('IX commitment mismatch');
  const result=await buildIntegratedAssuranceIX(...args);
  if(result.encoded!==encoded||result.digest!==pin)throw Error('IX reproduction mismatch');
  return Object.freeze({...result,reproduction:'VERIFIED'});
}
