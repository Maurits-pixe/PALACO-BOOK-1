import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {checkXIIOriginalBindings,encodeAssuranceXII,buildIntegratedAssuranceXII} from '../scripts/integrated-constitutional-assurance-xii.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const h='a'.repeat(64),other='b'.repeat(64),commit='c'.repeat(40);
function fixture(){
  const dist=['manifest',h,1,'portable',h,h,'d'.repeat(88),'e'.repeat(128)];
  const roots=Array(8).fill('/fixture');
  const crash=Array(10).fill(h);crash[8]={commit};
  const x={roots,distribution:dist,ix:{custody:Array(5).fill(h),viii:{vii:{expectedCommit:commit,crash}}}};
  const runtime=Array(8).fill(h),sync=Array(5).fill(h),recovery=Array(9).fill(h);
  runtime[6]=Array(8).fill(h);runtime[6][5]=commit;
  runtime[7]=[roots[6],commit,h,roots[7],[...dist]];
  sync[0]=Array(7).fill(h);
  const bytes=Buffer.from('fixture only');
  const archive=[bytes,sha(bytes),commit,h,h,h,...dist.slice(2)];
  const reproduction=[roots[6],commit,h,h,h,h,...dist.slice(2,6)];
  return {xi:{context:h,x,readiness:[h,runtime,sync,recovery,h]},
    candidate:[h,h,archive,reproduction,[],[],h,'/vault',[],h],candidatePin:h};
}
test('phase 310 exact original distribution binding before external operations',async()=>{
  const a=fixture(),expected=checkXIIOriginalBindings(a.xi,a.candidate,a.candidatePin);
  assert.equal(expected.archive,sha(a.candidate[2][0]));
  assert.equal(expected.commit,commit);
  for(const mutate of [
    v=>v.candidate[0]=other,
    v=>v.candidate[2][2]='d'.repeat(40),
    v=>v.candidate[2][3]=other,
    v=>v.candidate[2][5]=other,
    v=>v.candidate[3][0]='/other',
    v=>v.candidate[3][5]=other,
    v=>v.candidate[2][6]=2,
    v=>v.candidate[2][10]='f'.repeat(88),
    v=>v.candidate[2][11]='f'.repeat(128)
  ]){
    const b=fixture();mutate(b);
    assert.throws(()=>checkXIIOriginalBindings(b.xi,b.candidate,b.candidatePin),/XII original distribution binding mismatch/);
    await assert.rejects(buildIntegratedAssuranceXII(b,h),/XII original distribution binding mismatch/);
  }
  const b=fixture();b.candidate[2][0][0]^=1;
  await assert.rejects(buildIntegratedAssuranceXII(b,h),/archive pin mismatch/);
  await assert.rejects(buildIntegratedAssuranceXII(new Proxy({},{}),h),/Invalid XII input/);
  const cycle={};cycle.self=cycle;
  await assert.rejects(buildIntegratedAssuranceXII(cycle,h),/Invalid XII input/);
  const getter={};Object.defineProperty(getter,'xi',{get(){throw Error('must not execute');}});
  await assert.rejects(buildIntegratedAssuranceXII(getter,h),/Missing XII field/);
});
test('phase 310 composition preserves quarantine, all open conditions and exact report anchors',()=>{
  const a=fixture(),e=checkXIIOriginalBindings(a.xi,a.candidate,a.candidatePin);
  const guard={context:h,commit,sourceDigest:h,governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED',certification:'NOT_CERTIFIED'};
  const xi={...guard,digest:h,assuranceXDigest:h,readinessDigest:h,manifestDigest:h,releaseDigest:h,kernelHistoryDigest:h,
    reportIdentity:'RUN_SPECIFIC',disposition:'REVIEW_ONLY',openConditions:['EXTERNAL_TRUST','DEPENDENCY_CLOSURE']};
  const candidate={...guard,digest:h,archiveDigest:e.archive,dependencyDigest:h,runtimeReviewDigest:h,interoperabilityDigest:h,
    vaultDigest:h,vaultHead:h,review:'TECHNICAL_REVIEW_ONLY',openConditions:['DEPENDENCY_CLOSURE','NATIVE_LIBRARY_INTEGRITY']};
  const encode=(x=xi,c=candidate)=>JSON.parse(encodeAssuranceXII(e,x,c));
  assert.equal(encode()[12],'REVIEW_ONLY');
  assert.equal(encode({...xi,disposition:'QUARANTINE_REQUIRED'})[12],'QUARANTINE_REQUIRED');
  assert.deepEqual(encode()[13],['DEPENDENCY_CLOSURE','EXTERNAL_TRUST','NATIVE_LIBRARY_INTEGRITY']);
  assert.deepEqual(encode().slice(-5),['DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
  assert.throws(()=>encode(xi,{...candidate,digest:other}),/verified evidence binding mismatch/);
  assert.throws(()=>encode(xi,{...candidate,vaultDigest:other}),/verified evidence binding mismatch/);
  assert.throws(()=>encode({...xi,releaseDigest:other}),/verified evidence binding mismatch/);
  assert.throws(()=>encode(xi,{...candidate,sourceDigest:other}),/common evidence mismatch/);
  assert.throws(()=>encode({...xi,authorization:'ALLOW'}),/governance mismatch/);
  assert.throws(()=>encode({...xi,disposition:'UNKNOWN'}),/Invalid XII disposition/);
  assert.throws(()=>encode(xi,{...candidate,openConditions:[]}),/Invalid XII conditions/);
  assert.throws(()=>encode(xi,{...candidate,openConditions:['invalid']}),/Invalid XII condition/);
  for(const [i,p] of [xi,candidate].entries())for(const k of Object.keys(p).filter(k=>k==='digest'||k.endsWith('Digest')||k==='vaultHead')){
    const reports=[{...xi},{...candidate}];delete reports[i][k];
    assert.throws(()=>encode(...reports),/Missing XII field/);
  }
});
