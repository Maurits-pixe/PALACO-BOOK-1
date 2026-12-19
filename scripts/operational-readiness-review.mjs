// Phase 319: original operational evidence replay; no application activation.
// A matching report does not establish operational readiness or deployment authority.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {verifyApplicationSourceInventory} from './application-source-inventory.mjs';
import {verifyStaticModuleGraph} from './static-module-dependency-graph.mjs';
import {verifyOfflineDependencyPackages} from './offline-dependency-package-verification.mjs';
import {verifyNativeLibraryInventory} from './native-library-integrity-verification.mjs';
import {reviewReproducibleApplicationBuild} from './reproducible-application-build-review.mjs';
import {verifyLocalRuntimeBoundary} from './isolated-local-runtime-boundary.mjs';
import {verifyLocalFunctionalAcceptance,encodeLocalAcceptanceCases} from './local-functional-acceptance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const OPEN=Object.freeze(['FULL_DEPENDENCY_CLOSURE','COMPILER_AND_DYNAMIC_MODULE_RESOLUTION','PACKAGE_CONTENTS_AND_SEMANTICS',
  'NATIVE_PACKAGE_DERIVATION_AND_ABI','INDEPENDENT_BUILD_EXECUTION_AND_TOOLCHAIN','LOADED_BUILD_IDENTITY',
  'SERVICE_PROCESS_BINDING','NETWORK_REACHABILITY_AND_ISOLATION','SECCOMP_AND_FILESYSTEM_POLICY',
  'CONTINUOUS_KERNEL_ENFORCEMENT','BROWSER_INTERACTION','DATABASE_PERSISTENCE','PLATFORM_CERTIFICATION','RELEASE_AUTHORIZATION']);
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[a-f0-9]+$/.test(v))throw Error('Invalid readiness pin');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid readiness input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing readiness field');return d.value;
}
function capture(input){
  let nodes=0,bytes=0;const active=new Set();
  function visit(v,depth){
    if(++nodes>10000||depth>12)throw Error('Readiness complexity limit');
    if(typeof v==='string'){
      bytes+=Buffer.byteLength(v);if(v.length>4096||bytes>1048576)throw Error('Readiness metadata limit');return v;
    }
    if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid readiness input');
    active.add(v);let out;
    if(Array.isArray(v)){
      if(v.length>128||Reflect.ownKeys(v).length!==v.length+1)throw Error('Invalid readiness array');
      out=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      const keys=Reflect.ownKeys(v);
      if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||keys.length>32||
        keys.some(k=>typeof k!=='string'||!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(k)||['constructor','prototype'].includes(k)))
        throw Error('Invalid readiness object');
      out=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);return Object.freeze(out);
  }
  return visit(input,0);
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid readiness tuple');return v;}
function bind(a){
  const context=hex(own(a,'context')),b=tuple(own(a,'build'),12),g=tuple(own(a,'graph'),4),
    n=tuple(own(a,'native'),3),r=tuple(own(a,'runtime'),4),f=tuple(own(a,'acceptance'),5);
  const commit=hex(b[1],40);
  for(const p of [b[2],b[3],b[4],b[5],b[9],b[10],b[11],g[3],n[2],r[3],f[4],own(a,'acceptancePin')])hex(p);
  if(g[0]!==b[0]||g[1]!==commit||g[2]!==b[2]||n[0]!==b[10]||r[2]!==b[11]||f[1]!==b[11]||f[2]!==r[3])
    throw Error('Readiness original evidence binding mismatch');
  if(encodeLocalAcceptanceCases(f[3]).digest!==f[4])throw Error('Readiness case set mismatch');
  return Object.freeze({context,commit,source:b[2],dependency:b[5],graph:g[3],packages:b[10],native:n[2],
    build:b[11],toolchain:b[9],runtime:r[3],cases:f[4],acceptance:a.acceptancePin});
}
export function checkOperationalReadinessBindings(input){return bind(capture(input));}
// Pure composition is not authentication. Called with original replay results.
export function encodeOperationalReadiness(expected,reports){
  const e=capture(expected),p=capture(reports);
  hex(own(e,'context'));hex(own(e,'commit'),40);
  const fields=['source','graph','packages','native','build','runtime','acceptance'];
  for(const k of [...fields,'dependency','toolchain','cases'])hex(own(e,k));
  for(const k of fields){
    const v=own(p,k);
    if(hex(own(v,'digest'))!==e[k])throw Error('Readiness report pin mismatch');
    if(own(v,'governance')!=='HOLD'||own(v,'authorization')!=='DENY'||own(v,'recoveryExecution')!=='BLOCKED')
      throw Error('Readiness governance mismatch');
  }
  const {source,graph,packages,native,build,runtime,acceptance}=p;
  for(const v of [source,graph,packages,build])if(own(v,'commit')!==e.commit)throw Error('Readiness commit mismatch');
  if(graph.sourceDigest!==e.source||packages.dependencyDigest!==e.dependency||native.packageReportDigest!==e.packages||
    build.sourceDigest!==e.source||build.packageReportDigest!==e.packages||build.toolchainDigest!==e.toolchain||
    runtime.buildReportDigest!==e.build||acceptance.buildReportDigest!==e.build||
    acceptance.runtimeBoundaryDigest!==e.runtime||acceptance.caseSetDigest!==e.cases)throw Error('Readiness report binding mismatch');
  if(source.scope!=='ALL_TRACKED_REGULAR_FILES'||packages.integrity!=='PINNED_COMPRESSED_BYTES_MATCH'||
    native.coverage!=='EXACT_SUPPLIED_INVENTORY_ONLY'||build.reproducibility!=='TWO_SUPPLIED_OUTPUT_TREES_MATCH'||
    runtime.resourcePolicy!=='KERNEL_CONFIGURED_LIMITS_OBSERVED'||runtime.networkNamespace!=='DISTINCT_AT_TWO_OBSERVATIONS'||
    acceptance.acceptance!=='PINNED_LOOPBACK_HTTP_RESPONSES_MATCH')throw Error('Readiness report status mismatch');
  for(const k of ['unresolvedCount','parseIssueCount','cycleResidualCount']){
    if(!Number.isSafeInteger(graph[k])||graph[k]<0)throw Error('Invalid readiness graph counter');
  }
  const disposition=graph.unresolvedCount||graph.parseIssueCount?'QUARANTINE_REQUIRED':'REVIEW_ONLY';
  return JSON.stringify([1,e.context,e.commit,...fields.map(k=>e[k]),e.dependency,e.toolchain,e.cases,
    graph.unresolvedCount,graph.parseIssueCount,graph.cycleResidualCount,disposition,OPEN,'NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
}
export async function reviewOperationalReadiness(input){
  const a=capture(input),e=bind(a),b=a.build;
  const source=verifyApplicationSourceInventory(b[0],b[1],b[2]);
  const graph=verifyStaticModuleGraph(...a.graph);
  const packages=verifyOfflineDependencyPackages(...[b[0],b[1],b[3],b[4],b[5],b[6]]);
  if(packages.digest!==e.packages)throw Error('Readiness package pin mismatch');
  const native=verifyNativeLibraryInventory(...a.native);
  const build=reviewReproducibleApplicationBuild(...b);
  const runtime=verifyLocalRuntimeBoundary(...a.runtime);
  const acceptance=await verifyLocalFunctionalAcceptance(...a.acceptance);
  // Recheck the actual runtime and all static inputs after the asynchronous probes.
  const finalRuntime=verifyLocalRuntimeBoundary(...a.runtime);
  if(finalRuntime.encoded!==runtime.encoded)throw Error('Readiness runtime changed');
  const finalBuild=reviewReproducibleApplicationBuild(...b);
  const finalNative=verifyNativeLibraryInventory(...a.native);
  const finalGraph=verifyStaticModuleGraph(...a.graph);
  if(finalBuild.encoded!==build.encoded||finalNative.encoded!==native.encoded||finalGraph.encoded!==graph.encoded)
    throw Error('Readiness static evidence changed');
  // Pass only the bounded scalar contract, not the potentially large encoded inventories.
  const omit=v=>Object.fromEntries(Object.entries(v).filter(([k,val])=>k!=='encoded'&&typeof val!=='object'));
  const reports=Object.fromEntries(Object.entries({source,graph,packages,native,build,runtime,acceptance}).map(([k,v])=>[k,omit(v)]));
  const encoded=encodeOperationalReadiness(e,reports),parsed=JSON.parse(encoded);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-OPERATIONAL-READINESS-V1\0'+encoded),
    context:e.context,commit:e.commit,sourceDigest:e.source,dependencyDigest:e.dependency,graphDigest:e.graph,
    packageReportDigest:e.packages,nativeDigest:e.native,buildReportDigest:e.build,runtimeBoundaryDigest:e.runtime,
    acceptanceDigest:e.acceptance,disposition:parsed[16],openConditions:OPEN,
    readiness:'TECHNICAL_REVIEW_ONLY',certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
