// Phase 300: replay online-assisted Assurance X and original offline readiness evidence.
// The result is run-specific, not a production certificate or release authorization.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceX} from './integrated-constitutional-assurance-x.mjs';
import {verifyConstitutionalDistributionReadiness} from './constitutional-distribution-readiness.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['EXTERNAL_TRUST_AND_CLOCK','ORGANIZATIONAL_INDEPENDENCE','PROVIDER_ATTEMPT_BINDING',
  'FULL_DEPENDENCY_CLOSURE','LOADED_RUNTIME_ATTESTATION','PHYSICAL_DEVICE_TRANSPORT',
  'GLOBAL_FRESHNESS_AND_REPLAY','UNIVERSAL_STORAGE_ATOMICITY_AND_POWER_LOSS',
  'CONTINUOUS_KERNEL_ENFORCEMENT','PLATFORM_CERTIFICATION','RELEASE_AND_RECOVERY_AUTHORIZATION']);
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid XI input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing XI field');return d.value;
}
function hex(v,n=64){
  if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid XI digest');
  return v;
}
function capture(input){
  let bytes=0,nodes=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>450000||depth>24)throw Error('XI complexity limit');
    if(typeof v==='string'){
      if(v.length>12582912)throw Error('XI field limit');
      bytes+=Buffer.byteLength(v);if(bytes>100663296)throw Error('XI byte budget');return v;
    }
    if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid XI input');
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>10000||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid XI array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      const keys=Reflect.ownKeys(v);
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||keys.length>64)throw Error('Invalid XI object');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))throw Error('Invalid XI key');
        bytes+=Buffer.byteLength(k);if(bytes>100663296)throw Error('XI byte budget');
      }
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid XI tuple');return v;}
// Original-input checks are executed before any network or filesystem inspection.
function bindOriginal(x,readiness,context){
  const roots=tuple(own(x,'roots'),8),dist=tuple(own(x,'distribution'),8);
  const ix=own(x,'ix'),viii=own(ix,'viii'),vii=own(viii,'vii');
  const crash=tuple(own(vii,'crash'),10),commit=hex(own(vii,'expectedCommit'),40);
  if(own(crash[8],'commit')!==commit)throw Error('XI original CI commit mismatch');
  const [ctx,r,s,c,pin]=tuple(readiness,5);
  hex(pin);
  const runtime=tuple(r,8),release=tuple(runtime[6],8),source=tuple(runtime[7],5);
  const transfer=tuple(tuple(s,5)[0],7),recovery=tuple(c,9);
  if(ctx!==context||release[4]!==context||transfer[3]!==context||recovery[4]!==context||
    tuple(own(ix,'custody'),5)[4]!==context)throw Error('XI original context mismatch');
  if(release[5]!==commit||source[1]!==commit||release[6]!==dist[1]||release[7]!==source[2]||
    source[0]!==roots[6]||source[3]!==roots[7]||JSON.stringify(tuple(source[4],8))!==JSON.stringify(dist))
    throw Error('XI original distribution binding mismatch');
  return {commit,manifest:hex(dist[1]),source:hex(source[2]),release:hex(release[2]),readiness:pin};
}
// Pure preflight and composition helpers are not independent evidence authentication.
export function checkXIOriginalBindings(x,readiness,context){
  hex(context);
  const captured=capture([x,readiness]);
  return Object.freeze(bindOriginal(captured[0],captured[1],context));
}
export function encodeAssuranceXI(context,expected,x,readiness){
  hex(context);
  const xFields=['digest','baseDigest','publicationDigest','timestampDigest','nativeDigest','sourceDigest',
    'distributionDigest','kernelHistoryDigest'];
  const rFields=['digest','context','releaseDigest','sourceDigest','manifestDigest','runtimeIdentityDigest',
    'synchronizationDigest','recoveryDigest'];
  for(const [proof,fields] of [[x,xFields],[readiness,rFields]])for(const k of fields)hex(own(proof,k));
  const commit=hex(own(expected,'commit'),40);
  for(const k of ['manifest','source','release','readiness'])hex(own(expected,k));
  if(x.distributionDigest!==expected.manifest||readiness.manifestDigest!==expected.manifest||
    readiness.sourceDigest!==expected.source||readiness.releaseDigest!==expected.release||
    readiness.digest!==expected.readiness||readiness.context!==context)throw Error('XI verified evidence binding mismatch');
  for(const proof of [x,readiness]){
    if(own(proof,'governance')!=='HOLD'||own(proof,'authorization')!=='DENY'||
      own(proof,'recoveryExecution')!=='BLOCKED'||own(proof,'certification')!=='NOT_CERTIFIED')
      throw Error('XI governance mismatch');
  }
  if(own(x,'reportIdentity')!=='RUN_SPECIFIC'||own(readiness,'distributionReadiness')!=='TECHNICAL_REVIEW_ONLY')
    throw Error('XI report status mismatch');
  const xd=own(x,'disposition'),rd=own(readiness,'disposition');
  if(!['QUARANTINE_REQUIRED','NO_CONFLICT_OBSERVED'].includes(xd)||
    !['QUARANTINE_REQUIRED','REVIEW_ONLY'].includes(rd))throw Error('Invalid XI disposition');
  const disposition=xd==='QUARANTINE_REQUIRED'||rd==='QUARANTINE_REQUIRED'?'QUARANTINE_REQUIRED':'REVIEW_ONLY';
  return JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_XI',context,commit,x.digest,readiness.digest,
    expected.manifest,expected.source,expected.release,x.kernelHistoryDigest,disposition,OPEN,'DRAFT','HOLD','DENY','BLOCKED']);
}
export async function buildIntegratedAssuranceXI(input,spkiPin,token=''){
  const a=capture(input),context=hex(own(a,'context')),x=own(a,'x'),readiness=own(a,'readiness');
  const expected=bindOriginal(x,readiness,context);
  // First establish the offline review; repeat after online-assisted X replay.
  const before=verifyConstitutionalDistributionReadiness(readiness);
  const base=await buildIntegratedAssuranceX(x,spkiPin,token);
  const after=verifyConstitutionalDistributionReadiness(readiness);
  if(before.digest!==after.digest||before.encoded!==after.encoded)throw Error('XI readiness changed during replay');
  const encoded=encodeAssuranceXI(context,expected,base,after);
  const disposition=base.disposition==='QUARANTINE_REQUIRED'||after.disposition==='QUARANTINE_REQUIRED'?
    'QUARANTINE_REQUIRED':'REVIEW_ONLY';
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-XI-V1\0'+encoded),
    context,commit:expected.commit,assuranceXDigest:base.digest,readinessDigest:after.digest,
    manifestDigest:expected.manifest,sourceDigest:expected.source,releaseDigest:expected.release,
    kernelHistoryDigest:base.kernelHistoryDigest,disposition,openConditions:OPEN,
    reportIdentity:'RUN_SPECIFIC',offlineReadiness:'TECHNICAL_REVIEW_ONLY',fullOfflineAssurance:'NOT_ESTABLISHED',
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
