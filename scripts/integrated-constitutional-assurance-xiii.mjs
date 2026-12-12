// Phase 320: bridge distinct source scopes and replay original XII and operational evidence.
// No production authority. Trusted local runtime and independently retained pins required.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceXII,checkXIIOriginalBindings} from './integrated-constitutional-assurance-xii.mjs';
import {reviewOperationalReadiness,checkOperationalReadinessBindings} from './operational-readiness-review.mjs';
import {verifyApplicationSourceInventory} from './application-source-inventory.mjs';
import {collectDistributionSource} from './distribution-source-equivalence.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[a-f0-9]+$/.test(v))throw Error('Invalid XIII pin');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid XIII input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing XIII field');return d.value;
}
function capture(input){
  let bytes=0,nodes=0,buffers=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>510000||depth>29)throw Error('XIII complexity limit');
    if(typeof v==='string'){
      bytes+=Buffer.byteLength(v);if(v.length>12582912||bytes>104857600)throw Error('XIII metadata limit');return v;
    }
    if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid XIII input');
    if(Buffer.isBuffer(v)){
      if(++buffers>1||v.length>96*1024*1024||Object.getPrototypeOf(v)!==Buffer.prototype)throw Error('Invalid XIII archive');
      return Buffer.from(v);
    }
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>10000||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid XIII array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      const keys=Reflect.ownKeys(v);
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||keys.length>64)throw Error('Invalid XIII object');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))throw Error('Invalid XIII key');
        bytes+=Buffer.byteLength(k);if(bytes>104857600)throw Error('XIII metadata limit');
      }
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function bind(a){
  const x=own(a,'xii'),op=own(a,'operational');
  const b=checkXIIOriginalBindings(own(x,'xi'),own(x,'candidate'),own(x,'candidatePin'));
  const o=checkOperationalReadinessBindings(op),r=x.candidate[3],build=op.build;
  if(b.context!==o.context||b.commit!==o.commit||b.dependency!==o.dependency||
    r[0]!==build[0]||r[3]!==build[3]||r[4]!==build[4])
    throw Error('XIII original evidence binding mismatch');
  return Object.freeze({context:b.context,commit:b.commit,scriptSource:b.source,applicationSource:o.source,
    dependency:b.dependency,archive:b.archive,manifest:b.manifest,candidate:b.candidate,
    graph:o.graph,packages:o.packages,native:o.native,build:o.build,runtime:o.runtime,acceptance:o.acceptance,
    operationalPin:hex(own(a,'operationalPin'))});
}
export function checkXIIIOriginalBindings(input){return bind(capture(input));}
// Compare the exact historical script projection, including byte size, SHA-256 and Git blob ID.
// Executable modes remain bound by the full application inventory, not the legacy projection.
export function verifyXIIISourceProjection(root,commit,scriptPin,applicationPin){
  hex(scriptPin);hex(applicationPin);hex(commit,40);
  const a=verifyApplicationSourceInventory(root,commit,applicationPin),s=collectDistributionSource(root,commit);
  if(s.digest!==scriptPin)throw Error('XIII script inventory pin mismatch');
  const projected=a.rows.filter(r=>r[0].startsWith('scripts/')&&r[0].endsWith('.mjs')).map(r=>[r[0],r[2],r[3],r[4]]);
  if(JSON.stringify(projected)!==JSON.stringify(s.rows))throw Error('XIII source projection mismatch');
  const encoded=JSON.stringify([1,commit,scriptPin,applicationPin,projected.length,a.fileCount]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-XIII-SOURCE-PROJECTION-V1\0'+encoded),
    commit,scriptSourceDigest:scriptPin,applicationSourceDigest:applicationPin,scriptCount:projected.length,fileCount:a.fileCount});
}
// Pure composition is not evidence authentication.
export function encodeAssuranceXIII(expected,base,operational,projection){
  const e=capture(expected),b=capture(base),o=capture(operational),p=capture(projection);
  hex(own(e,'commit'),40);
  for(const k of ['context','scriptSource','applicationSource','dependency','archive','manifest','candidate','graph','packages','native','build','runtime','acceptance','operationalPin'])hex(own(e,k));
  for(const v of [b,o]){
    hex(own(v,'digest'));
    if(own(v,'context')!==e.context||own(v,'commit')!==e.commit||own(v,'dependencyDigest')!==e.dependency)
      throw Error('XIII common evidence mismatch');
    if(own(v,'governance')!=='HOLD'||own(v,'authorization')!=='DENY'||own(v,'recoveryExecution')!=='BLOCKED'||own(v,'certification')!=='NOT_CERTIFIED')
      throw Error('XIII governance mismatch');
    if(!['REVIEW_ONLY','QUARANTINE_REQUIRED'].includes(own(v,'disposition')))throw Error('Invalid XIII disposition');
  }
  if(b.sourceDigest!==e.scriptSource||b.archiveDigest!==e.archive||b.manifestDigest!==e.manifest||b.candidateDigest!==e.candidate||
    o.sourceDigest!==e.applicationSource||o.digest!==e.operationalPin||o.graphDigest!==e.graph||o.packageReportDigest!==e.packages||
    o.nativeDigest!==e.native||o.buildReportDigest!==e.build||o.runtimeBoundaryDigest!==e.runtime||o.acceptanceDigest!==e.acceptance)
    throw Error('XIII report binding mismatch');
  if(b.reportIdentity!=='RUN_SPECIFIC'||o.readiness!=='TECHNICAL_REVIEW_ONLY')throw Error('XIII report status mismatch');
  if(p.commit!==e.commit||p.scriptSourceDigest!==e.scriptSource||p.applicationSourceDigest!==e.applicationSource||
    !Number.isSafeInteger(p.scriptCount)||p.scriptCount<1||!Number.isSafeInteger(p.fileCount)||p.fileCount<p.scriptCount)
    throw Error('XIII projection binding mismatch');
  const projectionEncoded=JSON.stringify([1,e.commit,e.scriptSource,e.applicationSource,p.scriptCount,p.fileCount]);
  if(p.encoded!==projectionEncoded||p.digest!==sha('PALACO-BOOK1-XIII-SOURCE-PROJECTION-V1\0'+projectionEncoded))
    throw Error('XIII projection commitment mismatch');
  const conditions=['FULL_POSITIVE_END_TO_END_REPLAY','INDEPENDENT_EXTERNAL_TRUST'];
  for(const v of [b,o]){
    const list=own(v,'openConditions');
    if(!Array.isArray(list)||list.length<1||list.length>128)throw Error('Invalid XIII conditions');
    for(const k of list){
      if(typeof k!=='string'||!/^[A-Z0-9_]{1,100}$/.test(k))throw Error('Invalid XIII condition');conditions.push(k);
    }
  }
  const disposition=[b,o].some(v=>v.disposition==='QUARANTINE_REQUIRED')?'QUARANTINE_REQUIRED':'REVIEW_ONLY';
  return JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_XIII',e.context,e.commit,b.digest,o.digest,p.digest,
    e.scriptSource,e.applicationSource,e.dependency,e.archive,e.build,e.runtime,e.acceptance,disposition,
    [...new Set(conditions)].sort(),'DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
}
export async function buildIntegratedAssuranceXIII(input,spkiPin,token=''){
  const a=capture(input),e=bind(a),root=a.operational.build[0];
  const projection=verifyXIIISourceProjection(root,e.commit,e.scriptSource,e.applicationSource);
  const before=await reviewOperationalReadiness(a.operational);
  if(before.digest!==e.operationalPin)throw Error('XIII operational pin mismatch');
  const base=await buildIntegratedAssuranceXII(a.xii,spkiPin,token);
  const after=await reviewOperationalReadiness(a.operational);
  if(after.digest!==before.digest||after.encoded!==before.encoded)throw Error('XIII operational evidence changed');
  if(verifyXIIISourceProjection(root,e.commit,e.scriptSource,e.applicationSource).encoded!==projection.encoded)
    throw Error('XIII source projection changed');
  const encoded=encodeAssuranceXIII(e,base,after,projection),parsed=JSON.parse(encoded);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-XIII-V1\0'+encoded),
    context:e.context,commit:e.commit,assuranceXIIDigest:base.digest,operationalDigest:after.digest,sourceProjectionDigest:projection.digest,
    scriptSourceDigest:e.scriptSource,applicationSourceDigest:e.applicationSource,dependencyDigest:e.dependency,
    disposition:parsed[14],openConditions:Object.freeze(parsed[15]),reportIdentity:'RUN_SPECIFIC',
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
