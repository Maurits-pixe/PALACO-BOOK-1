// Phase 270: integrated evidence replay; external pins are prerequisites, not authorization.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceVII} from './integrated-constitutional-assurance-vii.mjs';
import {verifySemanticCrashEvidence} from './semantic-crash-evidence.mjs';
import {verifyLiveCIProvider} from './live-ci-provider-authentication.mjs';
import {verifyNonceHistory} from './external-nonce-rollback-protection.mjs';
import {auditSplitViewIncidents} from './durable-split-view-incident-quarantine.mjs';
import {verifyRevocationMonitoring} from './continuous-revocation-monitoring.mjs';
import {verifySnapshotWithCgroupLimits} from './cgroup-memory-process-isolation.mjs';
import {verifyPortableEvidence} from './cross-platform-evidence-compatibility.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const CONDITIONS=Object.freeze(['EXTERNAL_PINS_AND_CLOCK','REAL_WORLD_INDEPENDENCE','NONCE_ISSUANCE_ORDER_AND_EXTERNAL_CUSTODY',
  'ARTIFACT_ATTEMPT_BINDING','INDEPENDENT_CRASH_EXECUTION_AND_POWER_LOSS','GLOBAL_REVOCATION_AND_LIVE_SCHEDULER',
  'ATOMIC_STORAGE','CGROUP_WORKER_MEMBERSHIP_AND_OOM_ENFORCEMENT','PLATFORM_CERTIFICATION','CONSTITUTIONAL_AUTHORIZATION']);
// Capture JSON-compatible own data, before asynchronous network access. No getters,
// proxies, inherited values, cycles or unbounded traversal. Unknown fields are rejected
// by the downstream schema where applicable, not silently trusted as evidence.
function capture(value){
  let bytes=0,nodes=0;
  const active=new Set();
  function visit(v,depth){
    if(++nodes>150000||depth>12)throw Error('VIII input complexity limit');
    if(typeof v==='string'){
      if(v.length>12*1024*1024)throw Error('VIII field limit');
      bytes+=Buffer.byteLength(v);if(bytes>32*1024*1024)throw Error('VIII input budget exceeded');
      return v;
    }
    if(Number.isSafeInteger(v)||v===null||typeof v==='boolean')return v;
    if(!v||typeof v!=='object'||types.isProxy(v)||active.has(v))throw Error('Invalid VIII input');
    active.add(v);
    let result;
    if(Array.isArray(v)){
      if(v.length>10000)throw Error('VIII array limit');
      result=Array.from({length:v.length},(_,i)=>visit(own(v,String(i)),depth+1));
    }else{
      if(Object.getPrototypeOf(v)!==Object.prototype&&Object.getPrototypeOf(v)!==null)throw Error('Invalid VIII object');
      const keys=Reflect.ownKeys(v);
      if(keys.length>64)throw Error('VIII object field limit');
      for(const k of keys){
        if(typeof k!=='string'||k.length>128||['__proto__','constructor','prototype'].includes(k))
          throw Error('Invalid VIII object key');
        bytes+=Buffer.byteLength(k);if(bytes>32*1024*1024)throw Error('VIII input budget exceeded');
      }
      result=Object.fromEntries(keys.map(k=>[k,visit(own(v,k),depth+1)]));
    }
    active.delete(v);
    return Object.freeze(result);
  }
  return visit(value,0);
}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid VIII input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing VIII input');
  return d.value;
}
function tuple(v,n){if(!Array.isArray(v)||v.length!==n)throw Error('Invalid VIII tuple');return v;}
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid VIII digest');return v;}
// Portable bundle must contain exactly the independently reproduced VII and crash bytes.
// Other evidence is bound by the VIII report rather than claimed as portable content.
export function checkPortableAssuranceBinding(bundle,base,crashReport,crashDigest){
  const wanted=[['ASSURANCE',base.digest,sha(base.encoded)],['CRASH_REPORT',crashDigest,sha(crashReport)]];
  const actual=bundle.entries.map(e=>[e.kind,e.id,e.digest]);
  const sort=a=>a.sort((x,y)=>x[1]<y[1]?-1:1);
  if(!same(sort(wanted),sort(actual)))throw Error('VIII portable content binding mismatch');
}
export async function buildIntegratedAssuranceVIII(evidence,issuance,nonceDirectory,incidentDirectory,input,spkiPin,token=''){
  const a=capture(input),vii=own(a,'vii'),op=own(vii,'operational'),base=own(op,'base');
  const crash=tuple(own(vii,'crash'),10),report=own(a,'crashReport');
  const history=tuple(own(a,'nonceHistory'),9),monitor=tuple(own(a,'monitoring'),4),portable=tuple(own(a,'portable'),7);
  const pins=own(a,'incidentPins'),group=own(a,'cgroup'),now=monitor[2];
  // Phase 271: reject malformed cross-layer shapes before dereferencing or I/O.
  for(const path of [evidence,issuance,nonceDirectory,incidentDirectory])
    if(typeof path!=='string'||!path.length||path.length>4096||path.includes('\0'))throw Error('Invalid VIII root');
  const anchor=[...tuple(own(op,'freshness'),4),...tuple(own(base,'storage'),4),
    ...tuple(own(base,'revocation'),4),...tuple(own(base,'registry'),6)];
  if(now!==op.freshness[3])throw Error('VIII trusted time mismatch');
  if(!Array.isArray(history[0])||!Array.isArray(history[1])||history[0].length!==history[1].length)
    throw Error('VIII nonce history coverage mismatch');
  if(history[0].length>64)throw Error('VIII nonce history limit');
  const matching=history[0].map((row,i)=>[tuple(row,4),tuple(history[1][i],6)]).filter(([row])=>row[0]===op.freshness[2]);
  if(matching.length!==1||matching[0][0][3]!==vii.markerDigest||!same(matching[0][1][5],anchor))
    throw Error('VIII nonce history binding mismatch');
  if(!Array.isArray(monitor[0])||!monitor[0].length)throw Error('VIII missing monitoring history');
  const last=tuple(monitor[0][monitor[0].length-1],7);
  if(monitor[0].length>32)throw Error('VIII monitoring limit');
  const historicalAnchor=[...anchor];historicalAnchor[3]=tuple(last[2],18)[3];
  if(!same(last[1],vii.revocationFreshness)||!same(last[2],historicalAnchor)||
    !same(last[3],vii.observations.slice(0,2))||!same(last[4],base.independence)||!same(last[5],op.roster))
    throw Error('VIII monitoring binding mismatch');
  const original=buildIntegratedAssuranceVII(evidence,issuance,nonceDirectory,vii);
  const semantic=verifySemanticCrashEvidence(report,...crash);
  if(semantic.digest!==original.crashDigest)throw Error('VIII crash binding mismatch');
  const nonce=verifyNonceHistory(nonceDirectory,...history);
  const incidents=auditSplitViewIncidents(incidentDirectory,pins);
  const monitored=verifyRevocationMonitoring(incidentDirectory,...monitor);
  // Monitoring incident pins must belong to the exact audited inventory.
  const required=new Set(monitor[0].filter(row=>row[6]!=='').map(row=>row[6]));
  const available=new Set(incidents.receipts.map(row=>row.storageDigest));
  for(const pin of required)if(!available.has(pin))throw Error('VIII missing audited incident');
  const bundle=verifyPortableEvidence(...portable);
  if(bundle.context!==original.digest||bundle.generation!==base.registry[2])throw Error('VIII portable context mismatch');
  checkPortableAssuranceBinding(bundle,original,report,semantic.digest);
  // Network call is read-only and uses exactly the original signed provenance.
  const provider=await verifyLiveCIProvider(crash[5],crash[6],crash[7],crash[8],crash[9],spkiPin,token);
  if(provider.digest!==semantic.provenanceDigest||provider.artifactDigest!==semantic.artifactDigest)
    throw Error('VIII provider binding mismatch');
  const kernel=verifySnapshotWithCgroupLimits(evidence,issuance,op.snapshotDigest,group);
  // Repeat local replay after network wait; not an atomic snapshot or writer freeze.
  const finalOriginal=buildIntegratedAssuranceVII(evidence,issuance,nonceDirectory,vii);
  if(finalOriginal.digest!==original.digest)throw Error('VIII base changed during verification');
  verifyNonceHistory(nonceDirectory,...history);
  auditSplitViewIncidents(incidentDirectory,pins);
  const finalMonitoring=verifyRevocationMonitoring(incidentDirectory,...monitor);
  if(finalMonitoring.head!==monitored.head||finalMonitoring.disposition!==monitored.disposition)
    throw Error('VIII monitoring changed during verification');
  const quarantine=original.disposition==='QUARANTINE_REQUIRED'||monitored.disposition==='QUARANTINE_REQUIRED'||incidents.count>0;
  const incidentRows=incidents.receipts.map(r=>[r.incident,r.storageDigest]).sort((x,y)=>x[0]<y[0]?-1:1);
  const encoded=JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_VIII',original.digest,semantic.digest,provider.digest,
    nonce.digest,monitored.head,incidentRows,bundle.digest,op.snapshotDigest,quarantine?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',
    CONDITIONS,'DRAFT','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VIII\0'+encoded),
    baseDigest:original.digest,providerVerification:provider.liveProviderVerification,nonceHistoryDigest:nonce.digest,
    monitoringHead:monitored.head,portableDigest:bundle.digest,incidentCount:incidents.count,kernel,
    disposition:quarantine?'QUARANTINE_REQUIRED':'NO_CONFLICT_OBSERVED',openConditions:CONDITIONS,
    certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export async function reverifyIntegratedAssuranceVIII(encoded,pin,...args){
  hex(pin);
  if(typeof encoded!=='string'||encoded.length>100000||sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-VIII\0'+encoded)!==pin)
    throw Error('VIII commitment mismatch');
  const result=await buildIntegratedAssuranceVIII(...args);
  if(result.encoded!==encoded||result.digest!==pin)throw Error('VIII reproduction mismatch');
  return Object.freeze({...result,reproduction:'VERIFIED'});
}
