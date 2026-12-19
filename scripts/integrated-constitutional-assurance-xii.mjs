// Phase 310: integrate original Assurance XI and reproducible release candidate evidence.
// Trusted local runtime, roots and independently retained pins remain prerequisites.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceXI,checkXIOriginalBindings} from './integrated-constitutional-assurance-xi.mjs';
import {reviewConstitutionalReleaseCandidate} from './constitutional-release-candidate-review.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid XII input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing XII field');return d.value;
}
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid XII pin');return v;}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid XII tuple');return v;}
function capture(input){
  let bytes=0,nodes=0,buffers=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>500000||depth>26)throw Error('XII complexity limit');
    if(typeof v==='string'){
      if(v.length>12582912)throw Error('XII field limit');
      bytes+=Buffer.byteLength(v);if(bytes>100663296)throw Error('XII metadata budget');return v;
    }
    if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid XII input');
    if(Buffer.isBuffer(v)){
      if(++buffers>1||v.length>96*1024*1024||Object.getPrototypeOf(v)!==Buffer.prototype)
        throw Error('Invalid XII archive buffer');
      return Buffer.from(v);
    }
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>10000||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid XII array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      const keys=Reflect.ownKeys(v);
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||keys.length>64)throw Error('Invalid XII object');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))throw Error('Invalid XII key');
        bytes+=Buffer.byteLength(k);if(bytes>100663296)throw Error('XII metadata budget');
      }
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function bind(xi,candidate,pin){
  hex(pin);
  const context=hex(own(xi,'context')),x=own(xi,'x'),readiness=own(xi,'readiness');
  const expected=checkXIOriginalBindings(x,readiness,context);
  const c=tuple(candidate,10),a=tuple(c[2],12),r=tuple(c[3],10);
  const dist=tuple(own(x,'distribution'),8),roots=tuple(own(x,'roots'),8);
  if(c[0]!==context||a[2]!==expected.commit||a[3]!==expected.source||a[5]!==expected.manifest||
    r[0]!==roots[6]||r[1]!==expected.commit||r[2]!==expected.source||
    a[4]!==r[5]||a[6]!==r[6]||a[7]!==r[7]||a[8]!==r[8]||a[9]!==r[9]||
    a[6]!==dist[2]||a[7]!==dist[3]||a[8]!==dist[4]||a[9]!==dist[5]||a[10]!==dist[6]||a[11]!==dist[7])
    throw Error('XII original distribution binding mismatch');
  if(!Buffer.isBuffer(a[0])||sha(a[0])!==hex(a[1]))throw Error('XII archive pin mismatch');
  return Object.freeze({...expected,context,archive:hex(a[1]),dependency:hex(a[4]),candidate:pin,vault:hex(c[9]),interoperability:hex(c[6])});
}
// Pure preflight and composition do not authenticate detached reports.
export function checkXIIOriginalBindings(xi,candidate,pin){
  const a=capture([xi,candidate]);return bind(a[0],a[1],pin);
}
export function encodeAssuranceXII(expected,xi,candidate){
  for(const k of ['context','archive','dependency','candidate','vault','interoperability','manifest','source','release','readiness'])hex(own(expected,k));
  hex(own(expected,'commit'),40);
  for(const [p,fields] of [[xi,['digest','assuranceXDigest','readinessDigest','manifestDigest','sourceDigest','releaseDigest','kernelHistoryDigest']],
    [candidate,['digest','archiveDigest','sourceDigest','dependencyDigest','runtimeReviewDigest','interoperabilityDigest','vaultDigest','vaultHead']]]){
    for(const k of fields)hex(own(p,k));
    if(own(p,'governance')!=='HOLD'||own(p,'authorization')!=='DENY'||own(p,'recoveryExecution')!=='BLOCKED'||own(p,'certification')!=='NOT_CERTIFIED')
      throw Error('XII governance mismatch');
    if(own(p,'context')!==expected.context||own(p,'commit')!==expected.commit||own(p,'sourceDigest')!==expected.source)
      throw Error('XII common evidence mismatch');
  }
  if(xi.manifestDigest!==expected.manifest||xi.releaseDigest!==expected.release||xi.readinessDigest!==expected.readiness||
    candidate.digest!==expected.candidate||candidate.archiveDigest!==expected.archive||candidate.dependencyDigest!==expected.dependency||
    candidate.vaultDigest!==expected.vault||candidate.interoperabilityDigest!==expected.interoperability)
    throw Error('XII verified evidence binding mismatch');
  if(own(xi,'reportIdentity')!=='RUN_SPECIFIC'||own(candidate,'review')!=='TECHNICAL_REVIEW_ONLY')throw Error('XII report status mismatch');
  const disposition=own(xi,'disposition');
  if(!['QUARANTINE_REQUIRED','REVIEW_ONLY'].includes(disposition))throw Error('Invalid XII disposition');
  const conditions=[];
  for(const p of [xi,candidate]){
    const list=own(p,'openConditions');
    if(types.isProxy(list)||!Array.isArray(list)||list.length<1||list.length>64)throw Error('Invalid XII conditions');
    for(let i=0;i<list.length;i++){
      const v=own(list,String(i));if(typeof v!=='string'||!/^[A-Z0-9_]{1,100}$/.test(v))throw Error('Invalid XII condition');conditions.push(v);
    }
  }
  return JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_XII',expected.context,expected.commit,xi.digest,candidate.digest,
    expected.archive,expected.manifest,expected.source,expected.dependency,expected.release,expected.vault,
    disposition,[...new Set(conditions)].sort(),'DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
}
export async function buildIntegratedAssuranceXII(input,spkiPin,token=''){
  const a=capture(input),xi=own(a,'xi'),candidate=own(a,'candidate'),pin=own(a,'candidatePin');
  const expected=bind(xi,candidate,pin);
  const before=reviewConstitutionalReleaseCandidate(...candidate);
  if(before.digest!==pin)throw Error('XII candidate pin mismatch');
  const base=await buildIntegratedAssuranceXI(xi,spkiPin,token);
  const after=reviewConstitutionalReleaseCandidate(...candidate);
  if(before.digest!==after.digest||before.encoded!==after.encoded)throw Error('XII candidate changed during replay');
  const encoded=encodeAssuranceXII(expected,base,after);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-XII-V1\0'+encoded),
    context:expected.context,commit:expected.commit,assuranceXIDigest:base.digest,candidateDigest:after.digest,
    archiveDigest:expected.archive,manifestDigest:expected.manifest,sourceDigest:expected.source,
    dependencyDigest:expected.dependency,releaseDigest:expected.release,vaultDigest:expected.vault,
    disposition:base.disposition,openConditions:Object.freeze(JSON.parse(encoded)[13]),
    reportIdentity:'RUN_SPECIFIC',fullOfflineAssurance:'NOT_ESTABLISHED',certification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
