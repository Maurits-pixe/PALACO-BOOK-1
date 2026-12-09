import test from 'node:test';
import assert from 'node:assert/strict';
import {encodeIXWorkerEvidence,checkIXContinuity,buildIntegratedAssuranceIX,reverifyIntegratedAssuranceIX} from '../scripts/integrated-constitutional-assurance-ix.mjs';
test('phase 280 rejects mismatched cross-layer evidence identities',()=>{
  const h=i=>String(i).repeat(64);
  const expected={nonce:h(1),issuanceDigest:h(2),freshnessDigest:h(3),provenanceDigest:h(4),artifactDigest:h(5),
    commit:'a'.repeat(40),crashDigest:h(6),monitoringHead:h(7),snapshotDigest:h(8)};
  const reports=[{nonce:h(1),issuanceDigest:h(2),freshnessDigest:h(3)},
    {provenanceDigest:h(4),artifactDigest:h(5),commit:expected.commit},
    {originalCommit:expected.commit,attestationDigest:h(6),reportDigest:h(5)},
    {head:h(7)},{digest:h(8)},{digest:h(8)}];
  assert.doesNotThrow(()=>checkIXContinuity(expected,...reports));
  for(let i=0;i<reports.length;i++)for(const key of Object.keys(reports[i])){
    const altered=reports.map((r,j)=>j===i?{...r,[key]:h(9)}:r);
    assert.throws(()=>checkIXContinuity(expected,...altered),/IX .*binding mismatch/);
  }
});
test('phase 280 rejects malformed captured evidence before external I/O',async()=>{
  const run=input=>buildIntegratedAssuranceIX('e','i','n','q','m','c',input,'a'.repeat(64));
  await assert.rejects(run(new Proxy({},{})),/Invalid IX input/);
  const cycle={};cycle.self=cycle;
  await assert.rejects(run(cycle),/Invalid IX input/);
  const accessor={};Object.defineProperty(accessor,'viii',{get(){throw Error('must not invoke');}});
  await assert.rejects(run(accessor),/Missing IX field/);
  await assert.rejects(run({arr:Object.assign([1],{extra:true})}),/Invalid IX array/);
  await assert.rejects(run({['__proto__']:1}),/Invalid IX key/);
  await assert.rejects(run({v:'x'.repeat(12582913)}),/IX field limit/);
  await assert.rejects(reverifyIntegratedAssuranceIX('wrong','0'.repeat(64)),/IX commitment mismatch/);
});

test('phase 281 binds observed cgroup identity, policy, counters and limitations',()=>{
  const group='/palaco/worker',worker={digest:'a'.repeat(64),fileCount:4,bytesReadBudget:72,
    cgroup:{group,identity:'42:123',memory:536870912,swap:0,tasks:64,quota:100000,period:100000},
    workerMembership:'PARENT_OBSERVED_AT_TWO_RENDEZVOUS',resourcePolicy:'KERNEL_CONFIGURED_LIMITS_OBSERVED',
    continuousMembership:'UNVERIFIED',oomEnforcement:'NOT_TESTED',sandbox:'NOT_ESTABLISHED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'};
  const encoded=encodeIXWorkerEvidence(worker,group);
  for(const [key,value] of [['identity','42:124'],['memory',268435456],['tasks',32],['quota',50000]])
    assert.notEqual(encodeIXWorkerEvidence({...worker,cgroup:{...worker.cgroup,[key]:value}},group),encoded);
  for(const [key,value] of [['fileCount',5],['bytesReadBudget',73],['digest','b'.repeat(64)]])
    assert.notEqual(encodeIXWorkerEvidence({...worker,[key]:value},group),encoded);
  assert.throws(()=>encodeIXWorkerEvidence(worker,'/other'),/identity mismatch/);
  assert.throws(()=>encodeIXWorkerEvidence({...worker,cgroup:{...worker.cgroup,memory:536870913}},group),/Cgroup resource policy exceeded/);
  assert.throws(()=>encodeIXWorkerEvidence({...worker,cgroup:{...worker.cgroup,swap:1}},group),/Cgroup resource policy exceeded/);
  assert.throws(()=>encodeIXWorkerEvidence({...worker,oomEnforcement:'VERIFIED'},group),/status mismatch/);
  assert.throws(()=>encodeIXWorkerEvidence({...worker,authorization:'ALLOW'},group),/status mismatch/);
  assert.throws(()=>encodeIXWorkerEvidence({...worker,fileCount:30001},group),/worker counters/);
  assert.throws(()=>encodeIXWorkerEvidence(new Proxy(worker,{}),group),/Invalid IX input/);
});
