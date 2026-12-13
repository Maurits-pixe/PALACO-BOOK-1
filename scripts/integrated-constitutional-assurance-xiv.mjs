// Phase 330: original XIII replay plus separately pinned fixture diagnostics.
// Fixture evidence never satisfies production readiness conditions.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {buildIntegratedAssuranceXIII,checkXIIIOriginalBindings} from './integrated-constitutional-assurance-xiii.mjs';
import {reviewFixtureDiagnosticLog} from './fixture-diagnostic-evidence-review.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid XIV pin');return v;}
function own(o,k){
 if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid XIV input');
 const d=Object.getOwnPropertyDescriptor(o,k);
 if(!d||!Object.hasOwn(d,'value'))throw Error('Missing XIV field');
 return d.value;
}
function status(r){
 for(const [k,v] of [['governance','HOLD'],['authorization','DENY'],['recoveryExecution','BLOCKED'],['certification','NOT_CERTIFIED']])
  if(own(r,k)!==v)throw Error('XIV governance mismatch');
}
// Pure composition accepts reports only after their callers have replayed original evidence.
export function encodeAssuranceXIV(base,fixture,expectedBasePin,expectedFixturePin){
 pin(expectedBasePin);pin(expectedFixturePin);
 status(base);status(fixture);
 if(own(base,'digest')!==expectedBasePin||own(fixture,'digest')!==expectedFixturePin)throw Error('XIV report pin mismatch');
 const commit=pin(own(base,'commit'),40),context=pin(own(base,'context'));
 if(own(fixture,'commit')!==commit)throw Error('XIV commit mismatch');
 if(own(base,'reportIdentity')!=='RUN_SPECIFIC'||own(fixture,'review')!=='FIXTURE_LOG_CLAIMS_CONSISTENT'||
    own(fixture,'provenance')!=='UNVERIFIED'||own(fixture,'independentExecution')!=='UNVERIFIED')
  throw Error('XIV evidence scope mismatch');
 const disposition=own(base,'disposition');
 if(!['REVIEW_ONLY','QUARANTINE_REQUIRED'].includes(disposition))throw Error('Invalid XIV disposition');
 const inherited=own(base,'openConditions');
 if(types.isProxy(inherited)||!Array.isArray(inherited)||inherited.length<1||inherited.length>256||Reflect.ownKeys(inherited).length!==inherited.length+1)
  throw Error('Invalid XIV conditions');
 const conditions=[];
 for(let i=0;i<inherited.length;i++){
  const k=own(inherited,String(i));
  if(typeof k!=='string'||!/^[A-Z0-9_]{1,100}$/.test(k))throw Error('Invalid XIV condition');
  conditions.push(k);
 }
 const run=own(fixture,'runId'),job=own(fixture,'jobId'),log=pin(own(fixture,'logDigest'));
 if(!Number.isSafeInteger(run)||run<=0||!Number.isSafeInteger(job)||job<=0)throw Error('Invalid XIV CI identity');
 conditions.push('FIXTURE_LOG_ORIGIN_AUTHENTICATION','INDEPENDENT_FIXTURE_EXECUTION','FULL_APPLICATION_OPERATIONAL_ACCEPTANCE');
 return JSON.stringify([1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_XIV',context,commit,expectedBasePin,expectedFixturePin,run,job,log,
 disposition,[...new Set(conditions)].sort(),'DEMONSTRATION_EVIDENCE_ONLY','DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
}
export async function buildIntegratedAssuranceXIV(xiii,spkiPin,expectedBasePin,fixtureBytes,runId,jobId,logPin,expectedFixturePin,token=''){
 pin(expectedBasePin);pin(expectedFixturePin);pin(logPin);
 const binding=checkXIIIOriginalBindings(xiii);
 if(types.isProxy(fixtureBytes)||!Buffer.isBuffer(fixtureBytes)||fixtureBytes.length===0||fixtureBytes.length>32*1024*1024)
  throw Error('XIV fixture byte budget');
 const bytes=Buffer.from(fixtureBytes);
 const fixture=reviewFixtureDiagnosticLog(bytes,binding.commit,runId,jobId,logPin);
 if(fixture.digest!==expectedFixturePin)throw Error('XIV fixture pin mismatch');
 const base=await buildIntegratedAssuranceXIII(xiii,spkiPin,token);
 if(base.context!==binding.context||base.commit!==binding.commit)throw Error('XIV original binding mismatch');
 const finalFixture=reviewFixtureDiagnosticLog(bytes,binding.commit,runId,jobId,logPin);
 if(finalFixture.encoded!==fixture.encoded)throw Error('XIV fixture evidence changed');
 const encoded=encodeAssuranceXIV(base,finalFixture,expectedBasePin,expectedFixturePin),p=JSON.parse(encoded);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-INTEGRATED-ASSURANCE-XIV-V1\0'+encoded),
 context:binding.context,commit:binding.commit,assuranceXIIIDigest:base.digest,fixtureDiagnosticDigest:fixture.digest,
 disposition:p[9],openConditions:Object.freeze(p[10]),scope:'DEMONSTRATION_EVIDENCE_ONLY',reportIdentity:'RUN_SPECIFIC',
 certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
