// Phase 290: original evidence replay with a separate run-specific kernel commitment.
// Trusted external pins, administrator-controlled roots and runtime are prerequisites.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceIX,encodeIXWorkerEvidence} from './integrated-constitutional-assurance-ix.mjs';
import {verifyCustodyPublicationHistory} from './independent-trust-anchor-publication-receipts.mjs';
import {verifyExternallyTimestampedNonce} from './externally-timestamped-nonce-issuance.mjs';
import {verifyNativeCIAttestation} from './provider-native-ci-attestation.mjs';
import {reproduceExactSourceCrash} from './exact-source-crash-reproduction.mjs';
import {resumeMonitoring} from './persistent-revocation-monitoring.mjs';
import {assertSharedWriterIdle} from './shared-evidence-writer-protocol.mjs';
import {verifyIndependentlyObservedCgroup} from './independent-cgroup-enforcement.mjs';
import {commitKernelSampleHistory} from './continuous-kernel-resource-evidence.mjs';
import {verifyOfflineDistribution} from './offline-distribution-integrity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['EXTERNAL_PUBLICATION_AND_CLOCK','ORGANIZATIONAL_INDEPENDENCE','PROVIDER_ATTEMPT_AND_NUMERIC_IDENTITY',
  'FULL_SOURCE_CLOSURE_AND_POWER_LOSS','GLOBAL_REVOCATION_AND_DAEMON','UNIVERSAL_WRITER_ATOMICITY',
  'CONTINUOUS_KERNEL_ENFORCEMENT','DISTRIBUTION_SOURCE_EQUIVALENCE','PLATFORM_CERTIFICATION','AUTHORIZATION']);
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid X input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing X field');
  return d.value;
}
function capture(input){
  let bytes=0,nodes=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>250000||depth>20)throw Error('X complexity limit');
    if(typeof v==='string'){
      if(v.length>12582912)throw Error('X field limit');
      bytes+=Buffer.byteLength(v);if(bytes>67108864)throw Error('X byte budget');return v;
    }
    if(Number.isSafeInteger(v)||v===null||typeof v==='boolean')return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid X input');
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>10000||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid X array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      const keys=Reflect.ownKeys(v);
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||keys.length>64)throw Error('Invalid X object');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))throw Error('Invalid X key');
        bytes+=Buffer.byteLength(k);if(bytes>67108864)throw Error('X byte budget');
      }
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid X tuple');return v;}
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid X digest');return v;}
// Phase 291: validate complete digest contracts, never accept matching undefined values.
export function checkXDigestContracts(base,pub,time,native,source,monitor,worker,distribution,expected){
  const fields=[
    [base,['digest','custodyDigest','temporalDigest','monitorCheckpointDigest','snapshotDigest','workerEvidenceDigest']],
    [pub,['digest','custodyDigest']],[time,['digest','causalDigest']],
    [native,['digest','artifactDigest']],[source,['digest','reportDigest']],
    [monitor,['digest']],[worker,['digest']],[distribution,['digest']],
    [expected,['artifactDigest','distributionPin']]
  ];
  for(const [proof,keys] of fields)for(const key of keys)hex(own(proof,key));
  const commit=own(expected,'commit'),repo=own(expected,'repository');
  if(typeof commit!=='string'||!/^[0-9a-f]{40}$/.test(commit)||
    typeof repo!=='string'||repo.length>200||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo))
    throw Error('Invalid X expected provenance');
  checkXBindings(base,pub,time,native,source,monitor,worker,distribution,expected);
}
// Pure cross-check only. Reports must be obtained by the original verifiers.
export function checkXBindings(base,pub,time,native,source,monitor,worker,distribution,expected){
  if(pub.custodyDigest!==base.custodyDigest||time.causalDigest!==base.temporalDigest)throw Error('X custody or temporal binding mismatch');
  if(native.commit!==expected.commit||source.commit!==expected.commit||native.repository!==expected.repository||
    native.artifactDigest!==expected.artifactDigest||source.reportDigest!==expected.artifactDigest)
    throw Error('X source provenance binding mismatch');
  if(monitor.digest!==base.monitorCheckpointDigest||worker.digest!==base.snapshotDigest)
    throw Error('X local evidence binding mismatch');
  if(distribution.digest!==expected.distributionPin)throw Error('X distribution binding mismatch');
  for(const proof of [base,pub,time,native,source,monitor,worker,distribution])
    if(proof.authorization!=='DENY'||proof.recoveryExecution!=='BLOCKED'||proof.governance!=='HOLD')throw Error('X governance mismatch');
}
export async function buildIntegratedAssuranceX(input,spkiPin,token=''){
  const a=capture(input),roots=tuple(own(a,'roots'),8);
  const [evidence,issuance,nonce,incident,monitorDir,coordinator,gitRoot,distributionDir]=roots;
  for(const p of roots)if(typeof p!=='string'||!p.length||p.length>4096||p.includes('\0'))throw Error('Invalid X root');
  const ix=own(a,'ix'),viii=own(ix,'viii'),vii=own(viii,'vii'),op=own(vii,'operational'),base=own(op,'base');
  const crash=tuple(own(vii,'crash'),10),fresh=tuple(own(op,'freshness'),4);
  const history=tuple(own(viii,'nonceHistory'),9),temporal=tuple(own(ix,'temporal'),2);
  const pubArgs=tuple(own(a,'publication'),5),timestamp=tuple(own(a,'timestamp'),3),
    native=tuple(own(a,'native'),11),distribution=tuple(own(a,'distribution'),8),custody=tuple(own(a,'custody'),6);
  const sourcePin=hex(own(a,'sourcePin'));
  if(!Array.isArray(history[0])||!Array.isArray(history[1])||history[0].length!==history[1].length||history[0].length>64)
    throw Error('X nonce coverage mismatch');
  const rows=history[0].map((r,i)=>[tuple(r,4),tuple(history[1][i],6)]).filter(([r])=>r[0]===fresh[2]);
  if(rows.length!==1)throw Error('X nonce binding mismatch');
  const expected=crash[8];
  if(native[2]!==crash[9]||native[3]!==expected.artifactDigest||native[8]!==expected.repository||native[10]!==expected.commit)
    throw Error('X native input binding mismatch');
  if(JSON.stringify(custody.slice(0,5))!==JSON.stringify(ix.custody)||pubArgs[4]!==fresh[3])
    throw Error('X publication input binding mismatch');
  const idle=()=>{for(const root of [evidence,issuance,nonce,incident,monitorDir])assertSharedWriterIdle(root);};
  idle();
  const original=await buildIntegratedAssuranceIX(evidence,issuance,nonce,incident,monitorDir,coordinator,ix,spkiPin,token);
  const pub=verifyCustodyPublicationHistory(custody,...pubArgs);
  const anchor=[...fresh,...tuple(base.storage,4),...tuple(base.revocation,4),...tuple(base.registry,6)];
  const time=verifyExternallyTimestampedNonce(rows[0][1].slice(0,4),anchor,...temporal,...timestamp);
  const nativeProof=verifyNativeCIAttestation(...native);
  const source=reproduceExactSourceCrash(gitRoot,expected.commit,sourcePin,viii.crashReport,...crash);
  const monitor=resumeMonitoring(monitorDir,incident,ix.monitoringPins,...viii.monitoring);
  const worker=await verifyIndependentlyObservedCgroup(evidence,issuance,op.snapshotDigest,viii.cgroup);
  const kernel=commitKernelSampleHistory(worker.digest,worker.kernelHistory.samples);
  if(kernel.digest!==worker.kernelHistory.digest||sha('PALACO-BOOK1-IX-WORKER-EVIDENCE-V1\0'+encodeIXWorkerEvidence(worker,viii.cgroup))!==original.workerEvidenceDigest)
    throw Error('X kernel evidence mismatch');
  const dist=verifyOfflineDistribution(distributionDir,...distribution);
  checkXDigestContracts(original,pub,time,nativeProof,source,monitor,worker,dist,{commit:expected.commit,repository:expected.repository,
    artifactDigest:expected.artifactDigest,distributionPin:distribution[1]});
  const final=await buildIntegratedAssuranceIX(evidence,issuance,nonce,incident,monitorDir,coordinator,ix,spkiPin,token);
  if(final.digest!==original.digest||verifyOfflineDistribution(distributionDir,...distribution).digest!==dist.digest)
    throw Error('X final replay mismatch');
  idle();
  const disposition=original.disposition==='QUARANTINE_REQUIRED'||monitor.disposition==='QUARANTINE_REQUIRED'?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED';
  const encoded=JSON.stringify([2,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_X',original.digest,pub.digest,time.digest,nativeProof.digest,
    source.digest,monitor.digest,dist.digest,kernel.digest,disposition,OPEN,'DRAFT','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-X-V2\0'+encoded),baseDigest:original.digest,
    publicationDigest:pub.digest,timestampDigest:time.digest,nativeDigest:nativeProof.digest,sourceDigest:source.digest,
    distributionDigest:dist.digest,kernelHistoryDigest:kernel.digest,kernelSampleCount:kernel.sampleCount,
    kernelMaxGapMs:kernel.maxGapMs,disposition,openConditions:OPEN,
    reportIdentity:'RUN_SPECIFIC',writerQuiescence:'POINT_OBSERVATIONS_ONLY',distributionSourceEquivalence:'UNVERIFIED',
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
