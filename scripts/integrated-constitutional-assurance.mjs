// Phase 230: reproducible assurance commitment, not production certification.
import { createHash } from 'node:crypto';
import { auditConstitutionalEvidence } from './constitutional-evidence-audit.mjs';
const DOMAIN='PALACO-BOOK1-INTEGRATED-ASSURANCE-IV-SHA256-V1\0';
const LIMIT=12000000;
const CONDITIONS=Object.freeze([
  'EXTERNAL_ANCHOR_AUTHENTICITY',
  'HISTORICAL_SOURCE_EVIDENCE_CUSTODY',
  'INDEPENDENT_CHALLENGE_ISSUANCE_CUSTODY',
  'SIGNER_INDEPENDENCE_AND_REVOCATION',
  'PRIVILEGED_STORAGE_ROLLBACK_PROTECTION',
  'ATOMIC_FILESYSTEM_SNAPSHOT_AND_CRASH_ASSURANCE',
  'AGGREGATE_RESOURCE_AND_PLATFORM_ASSURANCE',
  'HISTORICAL_CHECKPOINT_EVOLUTION',
  'EXPLICIT_CONSTITUTIONAL_AUTHORIZATION'
]);
function hex(v){
  if(typeof v!=='string'||v.length!==64||!/^[0-9a-f]{64}$/.test(v)) throw new Error('Invalid assurance digest');
  return v;
}
const digest=encoded=>createHash('sha256').update(DOMAIN).update(encoded).digest('hex');
// Re-run the underlying filesystem audit; never accept a detached success object.
export function buildIntegratedAssurance(directory,history,count,head,fingerprint,bundles,spent){
  const audit=auditConstitutionalEvidence(directory,history,count,head,fingerprint,bundles,spent);
  const encoded=JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_IV',
    audit.digest,audit.encoded,CONDITIONS,'DRAFT','HOLD','DENY','BLOCKED']);
  if(Buffer.byteLength(encoded)>LIMIT) throw new Error('Assurance report size limit');
  return Object.freeze({encoded,digest:digest(encoded),auditDigest:audit.digest,
    incidentCount:audit.count,bundleCount:audit.bundleCount,spentCount:audit.spentCount,
    orphanIncidents:audit.orphanIncidents,openConditions:CONDITIONS,
    integrity:'VERIFIED_AGAINST_SUPPLIED_ANCHORS',custody:'UNVERIFIED',
    independence:'UNVERIFIED',certification:'NOT_CERTIFIED',governance:'HOLD',
    recoveryExecution:'BLOCKED',authorization:'DENY'});
}
export function reverifyIntegratedAssurance(encoded,expectedDigest,directory,history,count,head,fingerprint,bundles,spent){
  hex(expectedDigest);
  if(typeof encoded!=='string'||encoded.length>LIMIT||Buffer.byteLength(encoded)>LIMIT||
    digest(encoded)!==expectedDigest) throw new Error('Assurance commitment mismatch');
  const current=buildIntegratedAssurance(directory,history,count,head,fingerprint,bundles,spent);
  if(current.encoded!==encoded||current.digest!==expectedDigest) throw new Error('Assurance reproduction mismatch');
  return Object.freeze({...current,reproduction:'VERIFIED'});
}
