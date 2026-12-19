// Phase 250: operational assurance VI; original evidence replay, never authorization.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { buildIntegratedAssuranceV } from './integrated-constitutional-assurance-v.mjs';
import { verifyAnchorFreshness } from './external-anchor-freshness.mjs';
import { verifyMultiWitnessCheckpoint } from './multi-witness-checkpoint.mjs';
import { verifyAuthorityRotation } from './registry-authority-rotation.mjs';
import { verifyCurrentAssessorDeclaration } from './assessor-revocation-continuity.mjs';
import { readIssuanceEvidence } from './durable-issuance-evidence.mjs';
import { verifyEvidenceSnapshot } from './evidence-snapshot-verification.mjs';
import { measureSnapshotVerification } from './measured-platform-resource-assurance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw new Error('Invalid operational input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw new Error('Missing operational input');
  return d.value;
}
function list(v,max){
  if(types.isProxy(v)||!Array.isArray(v)||v.length>max)throw new Error('Invalid operational list');
  const out=[];for(let i=0;i<v.length;i++)out.push(own(v,String(i)));return out;
}
function tuple(v,n){const a=list(v,n);if(a.length!==n)throw new Error('Invalid operational tuple');return a;}
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw new Error('Invalid operational digest');return v;}
// Phase 251: capture own primitive data once, before verification.
function primitive(v){
  if(typeof v!=='string'&&typeof v!=='number')throw new Error('Invalid operational primitive');
  if(typeof v==='string'&&(v.length>720000||Buffer.byteLength(v)>720000))
    throw new Error('Operational primitive size limit');
  if(typeof v==='number'&&!Number.isSafeInteger(v))throw new Error('Invalid operational integer');
  return v;
}
function captureTuple(v,n){return Object.freeze(tuple(v,n).map(primitive));}
function captureIds(v,max){
  const out=list(v,max).map(hex);
  if(new Set(out).size!==out.length)throw new Error('Duplicate operational inventory');
  return Object.freeze(out);
}
function captureBase(input){
  return Object.freeze({
    registry:captureTuple(own(input,'registry'),6),
    revocation:captureTuple(own(input,'revocation'),4),
    independence:captureTuple(own(input,'independence'),5),
    storage:captureTuple(own(input,'storage'),4),
    checkpoint:captureTuple(own(input,'checkpoint'),4),
    history:captureIds(own(input,'history'),10000),
    bundles:captureIds(own(input,'bundles'),10000),
    spent:captureIds(own(input,'spent'),64),
    transitionFingerprint:hex(own(input,'transitionFingerprint')),
    issuance:Object.freeze(list(own(input,'issuance'),64).map(v=>captureTuple(v,3)))
  });
}
const CONDITIONS=Object.freeze(['EXTERNAL_PINS_AND_CLOCK_AUTHENTICITY','NONCE_SINGLE_USE_AND_CUSTODY',
  'REAL_WORLD_SIGNER_INDEPENDENCE','EXTERNAL_DURABLE_STORAGE_AND_POWER_LOSS','ATOMIC_SNAPSHOT_AND_WRITER_QUIESCENCE',
  'HARD_PROCESS_ISOLATION_AND_PLATFORM_CERTIFICATION','CROSS_AUTHORITY_ASSESSOR_MIGRATION',
  'FRESH_REVOCATION_AND_SPLIT_VIEW_MONITORING','INDEPENDENT_CRASH_TEST_PROVENANCE','EXPLICIT_CONSTITUTIONAL_AUTHORIZATION']);
// One verified rotation into the active registry, one current revocation advance.
// All pins and policy inputs are supplied by independently trusted custody.
// Runtime measurements are deliberately excluded from the deterministic commitment.
export function buildIntegratedAssuranceVI(evidenceDirectory,issuanceDirectory,input){
  const base=captureBase(own(input,'base'));
  const reg=tuple(own(base,'registry'),6),rev=tuple(own(base,'revocation'),4),
    ind=tuple(own(base,'independence'),5),storage=tuple(own(base,'storage'),4),
    cp=tuple(own(base,'checkpoint'),4),history=list(own(base,'history'),10000),
    spent=list(own(base,'spent'),64),issuance=list(own(base,'issuance'),64).map(v=>tuple(v,3));
  const rotation=tuple(own(input,'rotation'),7),oldReg=captureTuple(rotation[3],6),oldRev=captureTuple(rotation[4],4);
  for(const i of [0,1,2,5,6])primitive(rotation[i]);
  const roster=captureTuple(own(input,'roster'),5),freshness=captureTuple(own(input,'freshness'),4);
  const quorum=tuple(own(input,'quorum'),2),witnesses=list(quorum[1],16).map(v=>captureTuple(v,2));
  primitive(quorum[0]);
  const pins=list(own(input,'issuancePins'),64).map(v=>captureTuple(v,2));
  const snapshotDigest=hex(own(input,'snapshotDigest'));
  if(pins.length!==spent.length||issuance.length!==spent.length)throw new Error('Operational issuance coverage mismatch');
  const expected=new Set(spent.map(hex)),seen=new Set();
  for(const [id,digest] of pins){hex(id);hex(digest);if(!expected.has(id)||seen.has(id))throw new Error('Operational issuance identity mismatch');seen.add(id);}
  // Bound additional replay work before filesystem access. Not a measured hard resource cap.
  if((pins.length+1)*history.length>20000)throw new Error('Operational replay budget exceeded');
  const rotated=verifyAuthorityRotation(rotation[0],rotation[1],rotation[2],oldReg,reg,oldRev,rotation[5],rotation[6]);
  if(rotated.registryDigest!==reg[1]||rotated.revocationDigest!==rev[1]||rotation[5]!==rev[0])
    throw new Error('Operational rotation continuity mismatch');
  const assessor=verifyCurrentAssessorDeclaration(ind,roster,reg);
  if(rotated.retired.includes(assessor.assessor))throw new Error('Operational retired assessor');
  const fresh=verifyAnchorFreshness(...freshness,...storage,...rev,...reg);
  const multi=verifyMultiWitnessCheckpoint(storage[0],storage[1],storage[2],quorum[0],witnesses,ind,rev,reg);
  const before=verifyEvidenceSnapshot(evidenceDirectory,issuanceDirectory,snapshotDigest);
  const report=buildIntegratedAssuranceV(evidenceDirectory,base);
  const expectedIssuance=new Set(issuance.map(row=>row[1])),stored=[];
  for(const [id,digest] of pins){
    const receipt=readIssuanceEvidence(issuanceDirectory,evidenceDirectory,id,digest,history,...cp,...reg);
    if(!expectedIssuance.delete(receipt.digest))throw new Error('Operational issuance declaration mismatch');
    stored.push([id,digest,receipt.digest]);
  }
  if(expectedIssuance.size)throw new Error('Operational issuance declaration coverage mismatch');
  const rows=JSON.parse(before.encoded)[1].filter(row=>row[0]==='issuance');
  if(rows.length!==pins.length||rows.some(row=>!seen.has(row[1].slice(0,-9))))throw new Error('Operational issuance inventory mismatch');
  stored.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  const measured=measureSnapshotVerification(evidenceDirectory,issuanceDirectory,snapshotDigest);
  const after=verifyEvidenceSnapshot(evidenceDirectory,issuanceDirectory,snapshotDigest);
  if(before.encoded!==after.encoded||measured.fileCount!==after.fileCount)throw new Error('Operational snapshot changed');
  const encoded=JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_VI',report.digest,rotated.digest,
    assessor.rosterDigest,fresh.digest,multi.digest,multi.witnesses,stored,snapshotDigest,
    CONDITIONS,'DRAFT','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VI\0'+encoded),
    baseDigest:report.digest,rotationDigest:rotated.digest,rosterDigest:assessor.rosterDigest,
    freshnessDigest:fresh.digest,quorumDigest:multi.digest,snapshotDigest,issuanceCount:stored.length,
    measurements:measured,crashTestProvenance:'NOT_VERIFIED_BY_RUNTIME',openConditions:CONDITIONS,
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function reverifyIntegratedAssuranceVI(encoded,expectedDigest,evidenceDirectory,issuanceDirectory,input){
  hex(expectedDigest);
  if(typeof encoded!=='string'||encoded.length>100000||sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VI\0'+encoded)!==expectedDigest)
    throw new Error('Assurance VI commitment mismatch');
  const report=buildIntegratedAssuranceVI(evidenceDirectory,issuanceDirectory,input);
  if(report.encoded!==encoded||report.digest!==expectedDigest)throw new Error('Assurance VI reproduction mismatch');
  return Object.freeze({...report,reproduction:'VERIFIED'});
}
