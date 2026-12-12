// Phase 260: replay original operational evidence across phases 251–259.
// Historical nonce inspection is read-only. Storage probes use private synthetic files.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { buildIntegratedAssuranceVI } from './integrated-constitutional-assurance-vi.mjs';
import { verifyCrashTestAttestation } from './crash-test-attestation.mjs';
import { readConsumedFreshnessNonce } from './durable-freshness-nonce.mjs';
import { verifyAssessorMigration } from './cross-authority-assessor-migration.mjs';
import { verifyRevocationFreshness } from './external-revocation-freshness.mjs';
import { compareRegisterObservations } from './independent-split-view-detection.mjs';
import { verifySnapshotWithKernelLimits } from './os-enforced-resource-isolation.mjs';
import { probeStorageDurability } from './cross-platform-durability-assurance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw new Error('Invalid VII input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw new Error('Missing VII input');
  return d.value;
}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw new Error('Invalid VII tuple');
  return Array.from({length:n},(_,i)=>own(v,String(i)));
}
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid VII digest');
  return v;
}
// Phase 261: schema-directed capture, no generic traversal or caller getters.
function captureInput(input){
  let bytes=0;
  function primitive(v){
    if(typeof v==='number'&&Number.isSafeInteger(v))return v;
    if(typeof v!=='string')throw new Error('Invalid VII primitive');
    if(v.length>720000)throw new Error('VII field size limit');
    const size=Buffer.byteLength(v);
    if(size>720000)throw new Error('VII field size limit');
    bytes+=size;
    if(bytes>8*1024*1024)throw new Error('VII aggregate input limit');
    return v;
  }
  function row(v,n){return Object.freeze(tuple(v,n).map(primitive));}
  function list(v,max,fn){
    if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw new Error('Invalid VII list');
    return Object.freeze(Array.from({length:v.length},(_,i)=>fn(own(v,String(i)))));
  }
  const op=own(input,'operational'),b=own(op,'base');
  const base=Object.freeze({
    registry:row(own(b,'registry'),6),revocation:row(own(b,'revocation'),4),
    independence:row(own(b,'independence'),5),storage:row(own(b,'storage'),4),
    checkpoint:row(own(b,'checkpoint'),4),history:list(own(b,'history'),10000,primitive),
    bundles:list(own(b,'bundles'),10000,primitive),spent:list(own(b,'spent'),64,primitive),
    transitionFingerprint:primitive(own(b,'transitionFingerprint')),
    issuance:list(own(b,'issuance'),64,v=>row(v,3))
  });
  const rot=tuple(own(op,'rotation'),7),q=tuple(own(op,'quorum'),2);
  const operational=Object.freeze({base,rotation:Object.freeze(rot.map((v,i)=>i===3?row(v,6):i===4?row(v,4):primitive(v))),
    roster:row(own(op,'roster'),5),freshness:row(own(op,'freshness'),4),
    quorum:Object.freeze([primitive(q[0]),list(q[1],16,v=>row(v,2))]),
    issuancePins:list(own(op,'issuancePins'),64,v=>row(v,2)),snapshotDigest:primitive(own(op,'snapshotDigest'))});
  const m=tuple(own(input,'migration'),4),o=tuple(own(input,'observations'),3),c=tuple(own(input,'crash'),10);
  const fields=['repository','repositoryId','commit','workflowId','runId','attempt','artifactId','artifactDigest','size','signer','provenanceDigest'];
  const expected=Object.freeze(Object.fromEntries(fields.map(k=>[k,primitive(own(c[8],k))])));
  return Object.freeze({operational,
    migration:Object.freeze(m.map((v,i)=>i===3?row(v,5):primitive(v))),
    revocationFreshness:row(own(input,'revocationFreshness'),6),
    observations:Object.freeze([row(o[0],3),row(o[1],3),primitive(o[2])]),
    crash:Object.freeze(c.map((v,i)=>i===8?expected:primitive(v))),
    markerDigest:primitive(own(input,'markerDigest')),expectedCommit:primitive(own(input,'expectedCommit'))});
}
const CONDITIONS=Object.freeze(['EXTERNAL_PIN_AND_CLOCK_AUTHENTICITY','NONCE_ISSUANCE_AND_EXTERNAL_ROLLBACK',
  'REAL_WORLD_INDEPENDENCE','LIVE_CI_PROVIDER_AND_CRASH_SCENARIO_SEMANTICS','GLOBAL_LATEST_REVOCATION_AND_MONITORING',
  'ATOMIC_STORAGE_AND_POWER_LOSS','FULL_SANDBOX_AND_RSS_LIMIT','CROSS_PLATFORM_CERTIFICATION',
  'EXTERNAL_CUSTODY_AND_CONSTITUTIONAL_AUTHORIZATION']);
// The supplied VI object is replayed rather than trusting its detached report.
// Trusted roots, runtime, code, and externally retained pins are prerequisites.
export function buildIntegratedAssuranceVII(evidence,issuance,nonceDirectory,input){
  input=captureInput(input);
  for(const path of [evidence,issuance,nonceDirectory])
    if(typeof path!=='string'||!path.length||path.length>4096||path.includes('\0'))throw new Error('Invalid VII root');
  const operational=own(input,'operational'),base=own(operational,'base');
  const reg=tuple(own(base,'registry'),6),rev=tuple(own(base,'revocation'),4),
    ind=tuple(own(base,'independence'),5),storage=tuple(own(base,'storage'),4);
  const rotation=tuple(own(operational,'rotation'),7),roster=tuple(own(operational,'roster'),5),
    fresh=tuple(own(operational,'freshness'),4);
  const migration=tuple(own(input,'migration'),4),revFresh=tuple(own(input,'revocationFreshness'),6);
  const observations=tuple(own(input,'observations'),3),crash=tuple(own(input,'crash'),10);
  const markerPin=hex(own(input,'markerDigest')),expectedCommit=hex(own(input,'expectedCommit'),40);
  const snapshot=hex(own(operational,'snapshotDigest'));
  const vi=buildIntegratedAssuranceVI(evidence,issuance,operational);
  const migrated=verifyAssessorMigration(migration[0],migration[1],migration[2],
    [rotation[0],rotation[1],rotation[2],rotation[3],reg,rotation[4],[rotation[5],rotation[6]]],
    migration[3],roster[0]);
  if(migrated.rosterDigest!==roster[1]||migrated.rotationDigest!==vi.rotationDigest)
    throw new Error('VII assessor migration binding mismatch');
  const latest=verifyRevocationFreshness(...revFresh,[...fresh,...storage,...rev,...reg]);
  if(latest.freshnessDigest!==vi.freshnessDigest)throw new Error('VII freshness binding mismatch');
  const marker=readConsumedFreshnessNonce(nonceDirectory,latest.nonce,latest.freshnessDigest,markerPin);
  // Same current revocation generation and nonce as the verified freshness evidence.
  const comparison=compareRegisterObservations(observations[0],observations[1],reg,rev,ind,roster,
    latest.revocationDigest,latest.generation,latest.nonce);
  const crashProof=verifyCrashTestAttestation(...crash);
  if(crashProof.commit!==expectedCommit)throw new Error('VII CI commit binding mismatch');
  // Matching observations must agree with the exact current revocation digest.
  const heads=[tuple(observations[0],3)[0],tuple(observations[1],3)[0]];
  const quarantine=comparison.disposition==='QUARANTINE_REQUIRED'||heads.some(h=>h!==latest.revocationDigest);
  // Independent externally pinned context must match the underlying freshness nonce.
  if(observations[2]!==latest.nonce)throw new Error('VII observation context mismatch');
  const kernel=verifySnapshotWithKernelLimits(evidence,issuance,snapshot);
  const durability=Object.freeze([probeStorageDurability(evidence),probeStorageDurability(issuance),probeStorageDurability(nonceDirectory)]);
  // Recheck the snapshot after probes; never include transient runtime metrics in the commitment.
  verifySnapshotWithKernelLimits(evidence,issuance,snapshot);
  const encoded=JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_VII',vi.digest,migrated.digest,
    latest.digest,marker.markerDigest,comparison.digest,crashProof.digest,expectedCommit,snapshot,
    quarantine?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',CONDITIONS,'DRAFT','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VII\0'+encoded),
    baseDigest:vi.digest,migrationDigest:migrated.digest,revocationFreshnessDigest:latest.digest,
    nonceMarkerDigest:marker.markerDigest,comparisonDigest:comparison.digest,crashDigest:crashProof.digest,
    disposition:quarantine?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',kernel,durability,openConditions:CONDITIONS,
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function reverifyIntegratedAssuranceVII(encoded,digest,evidence,issuance,nonceDirectory,input){
  hex(digest);
  if(typeof encoded!=='string'||encoded.length>100000||sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VII\0'+encoded)!==digest)
    throw new Error('VII commitment mismatch');
  const report=buildIntegratedAssuranceVII(evidence,issuance,nonceDirectory,input);
  if(report.encoded!==encoded||report.digest!==digest)throw new Error('VII reproduction mismatch');
  return Object.freeze({...report,reproduction:'VERIFIED'});
}
