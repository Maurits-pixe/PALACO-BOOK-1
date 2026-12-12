// Phase 309: replay original release evidence and bind exact reports to vault objects.
// Technical review only. No signing, installation, publication or recovery.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {verifyReproducibleSourceArchive} from './reproducible-offline-source-archive.mjs';
import {reviewOfflineRuntimeAndArchive} from './independent-offline-runtime-self-test.mjs';
import {verifyMultiDeviceOfflineInteroperability} from './multi-device-offline-interoperability.mjs';
import {inspectOfflineEvidenceVault} from './durable-offline-evidence-vault.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['FULL_APPLICATION_SOURCE','DEPENDENCY_CLOSURE','NATIVE_LIBRARY_INTEGRITY',
  'INDEPENDENT_BUILD_ENVIRONMENTS','MEASURED_RUNTIME_IDENTITY','PHYSICAL_DEVICE_INDEPENDENCE',
  'OBSERVED_TRANSPORT','GLOBAL_REPLAY_PROTECTION','POWER_LOSS_DURABILITY','PLATFORM_CERTIFICATION','RELEASE_AUTHORIZATION']);
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid candidate pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid candidate tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid candidate entry');return d.value;
  });
}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid candidate report');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing candidate field');return d.value;
}
function guard(report){
  if(own(report,'governance')!=='HOLD'||own(report,'authorization')!=='DENY'||own(report,'recoveryExecution')!=='BLOCKED')
    throw Error('Candidate governance mismatch');
}
function reportBytes(domain,report){
  const encoded=own(report,'encoded'),digest=hex(own(report,'digest'));
  if(typeof encoded!=='string'||Buffer.byteLength(encoded)>2*1024*1024||sha(domain+'\0'+encoded)!==digest)
    throw Error('Candidate report commitment mismatch');
  return Buffer.from(encoded);
}
// Canonical vault objects are the exact encoded runtime and device reports, not
// merely their domain-separated report digests. The vault uses raw byte SHA-256.
export function encodeCandidateReview(context,reproduction,runtime,devices,vault){
  hex(context);
  for(const p of [reproduction,runtime,devices,vault])guard(p);
  for(const p of [reproduction,runtime,devices,vault])hex(own(p,'digest'));
  const archive=hex(own(reproduction,'digest')),simulation=hex(own(runtime,'installationSimulationDigest'));
  if(own(reproduction,'integrity')!=='EXACT_LOCAL_REPRODUCTION'||own(runtime,'status')!=='REVIEW_ONLY'||
    own(devices,'receiptIdentity')!=='VERIFIED_SIGNED_CLAIMS'||own(vault,'integrity')!=='TWO_PASS_PINNED_HISTORY_MATCH')
    throw Error('Candidate evidence status mismatch');
  if(own(runtime,'archiveDigest')!==archive||own(devices,'archiveDigest')!==archive||
    own(devices,'installationSimulationDigest')!==simulation||own(devices,'localSelfTestDigest')!==hex(own(runtime,'runtimeSelfTestDigest'))||
    own(devices,'context')!==context||own(vault,'context')!==context)throw Error('Candidate evidence binding mismatch');
  const deviceCount=own(devices,'deviceCount');
  if(!Number.isSafeInteger(deviceCount)||deviceCount<2||deviceCount>16)throw Error('Candidate device count mismatch');
  const runtimeBytes=reportBytes('PALACO-BOOK1-RUNTIME-ARCHIVE-REVIEW-V1',runtime);
  const deviceBytes=reportBytes('PALACO-BOOK1-INTEROPERABILITY-HEAD-V1',devices);
  const vaultBytes=reportBytes('PALACO-BOOK1-VAULT-INSPECTION-V1',vault);
  const [v,ctx,pins,rows]=tuple(JSON.parse(vaultBytes.toString('utf8')),4);
  if(v!==1||ctx!==context||!Array.isArray(rows)||!Array.isArray(pins)||rows.length!==pins.length||
    rows.length!==own(vault,'count')||rows.length>64||pins.at(-1)!==own(vault,'head'))
    throw Error('Candidate vault contract mismatch');
  const objects=rows.map(row=>tuple(row,2));
  for(const bytes of [runtimeBytes,deviceBytes])
    if(objects.filter(r=>r[0]===sha(bytes)&&r[1]===bytes.length).length!==1)
      throw Error('Candidate required evidence absent from vault');
  return JSON.stringify([1,context,hex(own(reproduction,'commit'),40),archive,hex(own(reproduction,'sourceDigest')),
    hex(own(reproduction,'dependencyDigest')),runtime.digest,devices.digest,vault.digest,hex(own(vault,'head')),
    deviceCount,OPEN,'REVIEW_ONLY','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
}
// Fixed original inputs; all external pins must be obtained independently.
// archiveInputs: phase 305 tuple; reproductionInputs: phase 304 builder tuple.
// The vault must already contain the exact encoded runtime and device reports.
export function reviewConstitutionalReleaseCandidate(context,selfTestPin,archiveInputs,reproductionInputs,roster,receipts,deviceHead,vaultDirectory,vaultPins,expectedVaultDigest){
  hex(context);hex(selfTestPin);hex(deviceHead);hex(expectedVaultDigest);
  const a=tuple(archiveInputs,12),r=tuple(reproductionInputs,10);
  if(types.isProxy(a[0])||!Buffer.isBuffer(a[0])||a[0].length>96*1024*1024)throw Error('Invalid candidate archive');
  a[0]=Buffer.from(a[0]);
  if(a[2]!==r[1]||a[3]!==r[2]||a[4]!==r[5]||a[6]!==r[6]||a[7]!==r[7]||a[8]!==r[8]||a[9]!==r[9])
    throw Error('Candidate original distribution binding mismatch');
  const pins=Array.isArray(vaultPins)&&!types.isProxy(vaultPins)&&vaultPins.length<=64?tuple(vaultPins,vaultPins.length).map(v=>hex(v)):(()=>{throw Error('Invalid candidate vault pins');})();
  const before=inspectOfflineEvidenceVault(vaultDirectory,context,pins);
  if(before.digest!==expectedVaultDigest)throw Error('Candidate vault pin mismatch');
  const reproduction=verifyReproducibleSourceArchive(a[0],a[1],...r);
  const runtime=reviewOfflineRuntimeAndArchive(selfTestPin,...a);
  const devices=verifyMultiDeviceOfflineInteroperability(context,selfTestPin,a,roster,receipts,deviceHead);
  const after=inspectOfflineEvidenceVault(vaultDirectory,context,pins);
  if(after.digest!==before.digest||after.encoded!==before.encoded)throw Error('Candidate vault changed');
  const encoded=encodeCandidateReview(context,reproduction,runtime,devices,after);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-RELEASE-CANDIDATE-REVIEW-V1\0'+encoded),
    context,commit:reproduction.commit,archiveDigest:reproduction.digest,sourceDigest:reproduction.sourceDigest,
    dependencyDigest:reproduction.dependencyDigest,runtimeReviewDigest:runtime.digest,interoperabilityDigest:devices.digest,
    vaultDigest:after.digest,vaultHead:after.head,deviceCount:devices.deviceCount,openConditions:OPEN,
    review:'TECHNICAL_REVIEW_ONLY',certification:'NOT_CERTIFIED',publication:'NOT_PERFORMED',
    installation:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
