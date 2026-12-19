// Phase 240: unified verification of original evidence; never a grant of authority.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { verifySignerIndependence } from './signer-independence.mjs';
import { verifyHistoricalCheckpointAdvance } from './signed-historical-checkpoint.mjs';
import { verifyChallengeIssuance } from './challenge-issuance-custody.mjs';
import { verifyRevocationAdvance } from './historical-revocation-continuity.mjs';
import { inspectCrashRecovery } from './crash-recovery-assurance.mjs';
import { validateAggregateInventoryBudget } from './aggregate-resource-assurance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw new Error('Invalid assurance input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw new Error('Missing assurance input');
  return d.value;
}
function list(input,max){
  if(types.isProxy(input)||!Array.isArray(input)||input.length>max)throw new Error('Invalid assurance list');
  const out=[];
  for(let i=0,n=input.length;i<n;i++)out.push(own(input,String(i)));
  return out;
}
function tuple(input,n){
  const out=list(input,n);
  if(out.length!==n)throw new Error('Invalid assurance tuple');
  return out;
}
// Phase 241: validate primitive fields before any cryptographic or filesystem work.
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw new Error('Invalid assurance hex field');
}
function envelope(v,max){
  if(typeof v!=='string'||v.length<1||v.length>max||Buffer.byteLength(v)>max)
    throw new Error('Invalid assurance envelope size');
}
function generation(v){
  if(!Number.isSafeInteger(v)||v<1)throw new Error('Invalid assurance generation');
}
function validateFields(registry,checkpoint,revocation,independence,storage,history,bundles,spent,transition,issuance){
  envelope(registry[0],50000);hex(registry[1]);generation(registry[2]);hex(registry[3],88);hex(registry[4]);hex(registry[5],128);
  for(const [row,max] of [[checkpoint,1024],[revocation,700000]]){
    envelope(row[0],max);hex(row[1]);envelope(row[2],max);hex(row[3],128);
  }
  envelope(independence[0],50000);hex(independence[1]);hex(independence[2],128);hex(independence[3],88);hex(independence[4]);
  envelope(storage[0],1024);hex(storage[1]);generation(storage[2]);hex(storage[3],128);
  for(const ids of [history,bundles,spent]){
    const seen=new Set();
    for(const id of ids){hex(id);if(seen.has(id))throw new Error('Duplicate assurance inventory identity');seen.add(id);}
  }
  hex(transition);
  for(const row of issuance){envelope(row[0],2048);hex(row[1]);hex(row[2],128);}
}
const CONDITIONS=Object.freeze(['EXTERNAL_PIN_AUTHENTICITY_AND_FRESHNESS','REAL_WORLD_INDEPENDENCE',
  'OBSERVED_ISSUANCE_AND_SOURCE_CUSTODY','DURABLE_EXTERNAL_ROLLBACK_PROTECTION',
  'ATOMIC_SNAPSHOT_AND_CRASH_DURABILITY','MEASURED_RESOURCE_AND_PLATFORM_ASSURANCE',
  'REGISTRY_ROTATION_AND_EXTERNAL_ASSESSOR_REVOCATION','EXPLICIT_CONSTITUTIONAL_AUTHORIZATION']);
// All pins must originate outside the audited store. Scope: one registry,
// one checkpoint advance, one revocation advance, one issuance per spent marker.
export function buildIntegratedAssuranceV(directory,input){
  const registry=tuple(own(input,'registry'),6);
  const checkpoint=tuple(own(input,'checkpoint'),4);
  const revocation=tuple(own(input,'revocation'),4);
  const independence=tuple(own(input,'independence'),5);
  const storage=tuple(own(input,'storage'),4);
  const history=list(own(input,'history'),10000);
  const bundles=list(own(input,'bundles'),10000);
  const spent=list(own(input,'spent'),10000);
  const transition=own(input,'transitionFingerprint');
  const issuance=list(own(input,'issuance'),64).map(row=>tuple(row,3));
  if(issuance.length!==spent.length)throw new Error('Issuance coverage mismatch');
  validateFields(registry,checkpoint,revocation,independence,storage,history,bundles,spent,transition,issuance);
  const base=validateAggregateInventoryBudget(history,bundles,spent);
  // Reserve repeated history verification and signed envelope parsing for each issuance.
  const reads=base.reads+(issuance.length+1)*history.length;
  const bytes=base.bytes+(issuance.length+1)*(history.length*601+104096)+1600000;
  const signatures=base.signatures+5+4*issuance.length;
  if(reads>base.limits.reads||bytes>base.limits.bytes||signatures>base.limits.signatures)
    throw new Error('Integrated resource budget exceeded');
  const cp=verifyHistoricalCheckpointAdvance(directory,history,...checkpoint,...registry);
  const rev=verifyRevocationAdvance(...revocation,...registry);
  const assess=verifySignerIndependence(...independence,...registry);
  const revoked=new Set(rev.revoked);
  if(revoked.has(cp.signer)||revoked.has(assess.assessor))throw new Error('Ineligible assurance signer');
  const seen=new Set(),expected=new Set(spent),receipts=[];
  for(const entry of issuance){
    const receipt=verifyChallengeIssuance(...entry,directory,history,...checkpoint,...registry);
    if(revoked.has(receipt.custodian))throw new Error('Ineligible issuance custodian');
    if(!expected.has(receipt.id)||seen.has(receipt.id))throw new Error('Issuance identity coverage mismatch');
    seen.add(receipt.id);receipts.push([receipt.id,receipt.digest,receipt.custodian]);
  }
  receipts.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  const crash=inspectCrashRecovery(...storage,directory,history,cp.count,cp.head,transition,bundles,spent,...revocation,...registry);
  const encoded=JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_V',cp.digest,rev.digest,assess.digest,
    crash.checkpoint,crash.digest,receipts,[reads,bytes,signatures],CONDITIONS,'DRAFT','HOLD','DENY','BLOCKED']);
  const digest=sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-V\0'+encoded);
  return Object.freeze({encoded,digest,checkpoint:cp.digest,revocation:rev.digest,independence:assess.digest,
    crashDiagnostic:crash.digest,disposition:crash.disposition,issuanceCount:receipts.length,
    resources:Object.freeze({reads,bytes,signatures,measurement:'CONSERVATIVE_ESTIMATE'}),
    openConditions:CONDITIONS,certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function reverifyIntegratedAssuranceV(encoded,expectedDigest,directory,input){
  if(typeof encoded!=='string'||encoded.length>100000||typeof expectedDigest!=='string'||
    !/^[0-9a-f]{64}$/.test(expectedDigest)||sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-V\0'+encoded)!==expectedDigest)
    throw new Error('Assurance V commitment mismatch');
  const current=buildIntegratedAssuranceV(directory,input);
  if(current.encoded!==encoded||current.digest!==expectedDigest)throw new Error('Assurance V reproduction mismatch');
  return Object.freeze({...current,reproduction:'VERIFIED'});
}
