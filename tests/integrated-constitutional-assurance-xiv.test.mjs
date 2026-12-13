import test from 'node:test';
import assert from 'node:assert/strict';
import {encodeAssuranceXIV,buildIntegratedAssuranceXIV} from '../scripts/integrated-constitutional-assurance-xiv.mjs';
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),commit='d'.repeat(40);
function reports(){
 const policy={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED',certification:'NOT_CERTIFIED'};
 return [
 {...policy,digest:a,context:c,commit,reportIdentity:'RUN_SPECIFIC',disposition:'REVIEW_ONLY',openConditions:['BROWSER_INTERACTION','DATABASE_PERSISTENCE','FULL_DEPENDENCY_CLOSURE']},
 {...policy,digest:b,commit,review:'FIXTURE_LOG_CLAIMS_CONSISTENT',provenance:'UNVERIFIED',independentExecution:'UNVERIFIED',runId:123,jobId:456,logDigest:c}
 ];
}
function encode(rs){return JSON.parse(encodeAssuranceXIV(rs[0],rs[1],a,b));}
test('phase 331 XIV preserves inherited and new conditions without granting authority',()=>{
 const rs=reports(),p=encode(rs);
 assert.deepEqual(p.slice(0,9),[1,'INTEGRATED_CONSTITUTIONAL_ASSURANCE_XIV',c,commit,a,b,123,456,c]);
 assert.equal(p[9],'REVIEW_ONLY');
 assert.deepEqual(p[10],['BROWSER_INTERACTION','DATABASE_PERSISTENCE','FIXTURE_LOG_ORIGIN_AUTHENTICATION','FULL_APPLICATION_OPERATIONAL_ACCEPTANCE','FULL_DEPENDENCY_CLOSURE','INDEPENDENT_FIXTURE_EXECUTION']);
 assert.deepEqual(p.slice(11),['DEMONSTRATION_EVIDENCE_ONLY','DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
 assert.deepEqual(encode(rs),p);
});
test('phase 331 XIV preserves quarantine disposition',()=>{
 const rs=reports();rs[0].disposition='QUARANTINE_REQUIRED';
 assert.equal(encode(rs)[9],'QUARANTINE_REQUIRED');
});
test('phase 331 XIV conditions canonicalize order and duplicates',()=>{
 const rs=reports(),p=encode(rs);
 rs[0].openConditions.reverse();rs[0].openConditions.push('BROWSER_INTERACTION');
 assert.deepEqual(encode(rs),p);
});
const cases=[
 ['base pin mismatch',r=>r[0].digest=c,/report pin mismatch/],
 ['fixture pin mismatch',r=>r[1].digest=c,/report pin mismatch/],
 ['commit mismatch',r=>r[1].commit='e'.repeat(40),/commit mismatch/],
 ['authorization escalation',r=>r[0].authorization='ALLOW',/governance mismatch/],
 ['fixture authorization escalation',r=>r[1].authorization='ALLOW',/governance mismatch/],
 ['false certification',r=>r[0].certification='CERTIFIED',/governance mismatch/],
 ['recovery activation',r=>r[1].recoveryExecution='ACTIVE',/governance mismatch/],
 ['governance release',r=>r[0].governance='GO',/governance mismatch/],
 ['false provenance',r=>r[1].provenance='VERIFIED',/scope mismatch/],
 ['false independent execution',r=>r[1].independentExecution='VERIFIED',/scope mismatch/],
 ['invalid base report identity',r=>r[0].reportIdentity='GLOBAL',/scope mismatch/],
 ['invalid fixture review',r=>r[1].review='CERTIFIED',/scope mismatch/],
 ['invalid disposition',r=>r[0].disposition='RELEASE',/Invalid XIV disposition/],
 ['empty conditions',r=>r[0].openConditions=[],/Invalid XIV conditions/],
 ['oversized conditions',r=>r[0].openConditions=Array(257).fill('OPEN'),/Invalid XIV conditions/],
 ['invalid condition syntax',r=>r[0].openConditions=['not valid'],/Invalid XIV condition/],
 ['sparse conditions',r=>r[0].openConditions=Array(2),/Invalid XIV conditions/],
 ['proxy conditions',r=>r[0].openConditions=new Proxy(['OPEN'],{}),/Invalid XIV conditions/],
 ['invalid run',r=>r[1].runId=0,/Invalid XIV CI identity/],
 ['invalid job',r=>r[1].jobId=1.5,/Invalid XIV CI identity/],
 ['invalid log pin',r=>r[1].logDigest='bad',/Invalid XIV pin/],
 ['invalid context',r=>r[0].context='bad',/Invalid XIV pin/]
];
for(const [name,mutate,pattern] of cases)test('phase 331 XIV rejects '+name,()=>{const r=reports();mutate(r);assert.throws(()=>encode(r),pattern);});
test('phase 331 XIV rejects accessors without invoking them',()=>{
 const rs=reports();let called=false;
 Object.defineProperty(rs[0],'context',{get(){called=true;return c;}});
 assert.throws(()=>encode(rs),/Missing XIV field/);assert.equal(called,false);
});
test('phase 331 XIV rejects invalid wrapper commitments before original replay',async()=>{
 await assert.rejects(buildIntegratedAssuranceXIV(null,'bad','bad',Buffer.alloc(0),123,456,c,b),/Invalid XIV pin/);
});
