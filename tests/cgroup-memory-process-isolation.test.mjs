import test from 'node:test';
import assert from 'node:assert/strict';
import {checkCgroupPolicy,verifySnapshotWithCgroupLimits} from '../scripts/cgroup-memory-process-isolation.mjs';
const policy={memory:'536870912',swap:'0',tasks:'64',cpu:'100000 100000'};
test('phase 268 rejects unlimited, malformed and excessive cgroup policies',()=>{
  assert.deepEqual(checkCgroupPolicy(policy),{memory:536870912,swap:0,tasks:64,quota:100000,period:100000});
  assert.equal(checkCgroupPolicy({...policy,memory:'268435456',cpu:'50000 100000'}).quota,50000);
  for(const [field,value] of [['memory','max'],['memory','536870913'],['memory','0'],['swap','1'],['swap','max'],['tasks','65'],['tasks','0'],['tasks','max'],['cpu','max 100000'],['cpu','100001 100000'],['cpu','100000 200000'],['cpu','0 100000'],['memory','01'],['tasks',64]]){
    assert.throws(()=>checkCgroupPolicy({...policy,[field]:value}),/cgroup/i);
  }
  assert.throws(()=>checkCgroupPolicy(new Proxy(policy,{})),/Invalid cgroup policy input/);
  const accessor={...policy};Object.defineProperty(accessor,'memory',{get(){throw Error('must not invoke');}});
  assert.throws(()=>checkCgroupPolicy(accessor),/Missing cgroup policy field/);
});
test('phase 268 fails closed without a matching dedicated cgroup',()=>{
  const check=group=>verifySnapshotWithCgroupLimits('missing','missing','a'.repeat(64),group);
  if(process.platform!=='linux'){assert.throws(()=>check('/palaco-test'),/Unsupported cgroup platform/);return;}
  for(const group of ['/','/../escape','/test/./child','relative','/test//child'])
    assert.throws(()=>check(group),/Invalid dedicated cgroup path/);
  assert.throws(()=>check('/palaco-nonexistent-phase-268-test-group'),/Cgroup membership mismatch/);
});
