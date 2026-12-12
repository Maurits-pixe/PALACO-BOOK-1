import test from 'node:test';
import assert from 'node:assert/strict';
import {encodeDistributionReadiness,verifyConstitutionalDistributionReadiness} from '../scripts/constitutional-distribution-readiness.mjs';
test('phase 299 report composition rejects missing identities and preserves quarantine',()=>{
  const h='a'.repeat(64),guard={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'};
  const runtime={...guard,digest:h,releaseDigest:h,sourceDigest:h,manifestDigest:h,runtimeDigest:h,integrity:'PINNED_EXECUTABLE_BYTES_MATCH'};
  const sync={...guard,digest:h,transferHead:h,acknowledgementHead:h,context:h,destination:h,recipientPossession:'SIGNED_CHALLENGE_VERIFIED'};
  const recovery={...guard,digest:h,intentDigest:h,observedDigest:h,originalDigest:h,proposedDigest:h,operationalWrites:'NOT_PERFORMED',lockRelease:'NOT_PERFORMED',disposition:'QUARANTINE_REQUIRED'};
  const report=JSON.parse(encodeDistributionReadiness(h,runtime,sync,recovery));
  assert.equal(report[11],'QUARANTINE_REQUIRED');
  assert.deepEqual(report.slice(-4),['DRAFT','HOLD','DENY','BLOCKED']);
  assert.equal(JSON.parse(encodeDistributionReadiness(h,runtime,sync,{...recovery,disposition:'COMPLETION_CONSISTENT_AT_OBSERVATION'}))[11],'REVIEW_ONLY');
  for(const [i,p] of [runtime,sync,recovery].entries()){
    for(const k of Object.keys(p).filter(k=>k==='digest'||k.endsWith('Digest')||['transferHead','acknowledgementHead','context','destination'].includes(k))){
      const a=[runtime,sync,recovery].map(x=>({...x}));delete a[i][k];
      assert.throws(()=>encodeDistributionReadiness(h,...a),/Missing readiness field/);
      a[i][k]='invalid';assert.throws(()=>encodeDistributionReadiness(h,...a),/Invalid readiness digest/);
    }
  }
  assert.throws(()=>encodeDistributionReadiness(h,runtime,{...sync,context:'b'.repeat(64)},recovery),/context mismatch/);
  assert.throws(()=>encodeDistributionReadiness(h,{...runtime,authorization:'ALLOW'},sync,recovery),/governance mismatch/);
  assert.throws(()=>encodeDistributionReadiness(h,runtime,sync,{...recovery,lockRelease:'PERFORMED'}),/status mismatch/);
  assert.throws(()=>encodeDistributionReadiness(h,runtime,sync,{...recovery,disposition:'UNKNOWN'}),/Invalid readiness recovery disposition/);
});
test('phase 299 bounded original input refuses inconsistent context before I/O',()=>{
  const h='a'.repeat(64),r=Array(8).fill(h),s=Array(5).fill(h),c=Array(9).fill(h);
  r[6]=Array(8).fill(h);r[7]=Array(5).fill(h);r[7][4]=Array(8).fill(h);s[0]=Array(7).fill(h);
  r[6][3]=1;r[7][4][2]=2;
  assert.throws(()=>verifyConstitutionalDistributionReadiness([h,r,s,c,h]),/context or generation mismatch/);
  r[7][4][2]=1;c[4]='b'.repeat(64);
  assert.throws(()=>verifyConstitutionalDistributionReadiness([h,r,s,c,h]),/context or generation mismatch/);
  assert.throws(()=>verifyConstitutionalDistributionReadiness(new Proxy([],{})),/Invalid readiness array/);
  const cyclic=[];cyclic.push(cyclic);
  assert.throws(()=>verifyConstitutionalDistributionReadiness(cyclic),/Invalid readiness array/);
  const accessor=[h];Object.defineProperty(accessor,'0',{get(){throw Error('must not execute');}});
  assert.throws(()=>verifyConstitutionalDistributionReadiness(accessor),/Missing readiness field/);
});
