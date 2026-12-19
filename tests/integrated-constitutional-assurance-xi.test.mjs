import test from 'node:test';
import assert from 'node:assert/strict';
import {checkXIOriginalBindings,encodeAssuranceXI,buildIntegratedAssuranceXI} from '../scripts/integrated-constitutional-assurance-xi.mjs';
const h='a'.repeat(64),other='b'.repeat(64),commit='c'.repeat(40);
function fixture(){
  const dist=Array(8).fill(h),roots=Array(8).fill('/fixture');
  const crash=Array(10).fill(h);crash[8]={commit};
  const x={roots,distribution:dist,ix:{custody:Array(5).fill(h),viii:{vii:{expectedCommit:commit,crash}}}};
  const r=Array(8).fill(h),s=Array(5).fill(h),c=Array(9).fill(h);
  r[6]=Array(8).fill(h);r[6][5]=commit;
  r[7]=[roots[6],commit,h,roots[7],[...dist]];
  s[0]=Array(7).fill(h);
  return {x,readiness:[h,r,s,c,h]};
}
test('phase 300 binds original inputs before I/O',async()=>{
  const {x,readiness}=fixture();
  assert.deepEqual(checkXIOriginalBindings(x,readiness,h),{commit,manifest:h,source:h,release:h,readiness:h});
  for(const mutate of [
    a=>a.x.ix.viii.vii.crash[8].commit='d'.repeat(40),
    a=>a.readiness[1][6][5]='d'.repeat(40),
    a=>a.readiness[1][7][1]='d'.repeat(40),
    a=>a.readiness[1][7][0]='/other',
    a=>a.readiness[1][7][3]='/other',
    a=>a.readiness[1][7][4][7]=other,
    a=>a.readiness[1][6][7]=other,
    a=>a.readiness[1][6][6]=other,
    a=>a.readiness[2][0][3]=other,
    a=>a.readiness[3][4]=other,
    a=>a.x.ix.custody[4]=other
  ]){
    const a=fixture();mutate(a);
    assert.throws(()=>checkXIOriginalBindings(a.x,a.readiness,h),/XI original .* mismatch/);
    await assert.rejects(buildIntegratedAssuranceXI({...a,context:h},h),/XI original .* mismatch/);
  }
  await assert.rejects(buildIntegratedAssuranceXI(new Proxy({},{}),h),/Invalid XI input/);
  const cyclic={};cyclic.self=cyclic;
  await assert.rejects(buildIntegratedAssuranceXI(cyclic,h),/Invalid XI input/);
  const getter={};Object.defineProperty(getter,'context',{get(){throw Error('must not execute');}});
  await assert.rejects(buildIntegratedAssuranceXI(getter,h),/Missing XI field/);
});
test('phase 300 composition validates evidence contracts and sticky quarantine',()=>{
  const expected={commit,manifest:h,source:h,release:h,readiness:h};
  const guard={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED',certification:'NOT_CERTIFIED'};
  const x={...guard,digest:h,baseDigest:h,publicationDigest:h,timestampDigest:h,nativeDigest:h,sourceDigest:other,
    distributionDigest:h,kernelHistoryDigest:h,reportIdentity:'RUN_SPECIFIC',disposition:'NO_CONFLICT_OBSERVED'};
  const r={...guard,digest:h,context:h,releaseDigest:h,sourceDigest:h,manifestDigest:h,runtimeIdentityDigest:h,
    synchronizationDigest:h,recoveryDigest:h,distributionReadiness:'TECHNICAL_REVIEW_ONLY',disposition:'REVIEW_ONLY'};
  const encode=(a=x,b=r)=>JSON.parse(encodeAssuranceXI(h,expected,a,b));
  assert.equal(encode()[10],'REVIEW_ONLY');
  assert.equal(encode({...x,disposition:'QUARANTINE_REQUIRED'})[10],'QUARANTINE_REQUIRED');
  assert.equal(encode(x,{...r,disposition:'QUARANTINE_REQUIRED'})[10],'QUARANTINE_REQUIRED');
  assert.deepEqual(encode().slice(-4),['DRAFT','HOLD','DENY','BLOCKED']);
  for(const [i,p] of [x,r].entries())for(const k of Object.keys(p).filter(k=>k==='digest'||k.endsWith('Digest')||k==='context')){
    const a=[{...x},{...r}];delete a[i][k];
    assert.throws(()=>encode(...a),/Missing XI field/);
    a[i][k]='invalid';assert.throws(()=>encode(...a),/Invalid XI digest/);
  }
  assert.throws(()=>encode({...x,distributionDigest:other}),/verified evidence binding mismatch/);
  assert.throws(()=>encode(x,{...r,sourceDigest:other}),/verified evidence binding mismatch/);
  assert.throws(()=>encode(x,{...r,authorization:'ALLOW'}),/governance mismatch/);
  assert.throws(()=>encode({...x,reportIdentity:'DETERMINISTIC'}),/report status mismatch/);
  assert.throws(()=>encode(x,{...r,disposition:'UNKNOWN'}),/Invalid XI disposition/);
});
