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
const CONDITIONS=Object.freeze(['EXTERNAL_PIN_AND_CLOCK_AUTHENTICITY','NONCE_ISSUANCE_AND_EXTERNAL_ROLLBACK',
  'REAL_WORLD_INDEPENDENCE','LIVE_CI_PROVIDER_AND_CRASH_SCENARIO_SEMANTICS','GLOBAL_LATEST_REVOCATION_AND_MONITORING',
  'ATOMIC_STORAGE_AND_POWER_LOSS','FULL_SANDBOX_AND_RSS_LIMIT','CROSS_PLATFORM_CERTIFICATION',
  'EXTERNAL_CUSTODY_AND_CONSTITUTIONAL_AUTHORIZATION']);
// The supplied VI object is replayed rather than trusting its detached report.
// Trusted roots, runtime, code, and externally retained pins are prerequisites.
export function buildIntegratedAssuranceVII(evidence,issuance,nonceDirectory,input){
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
