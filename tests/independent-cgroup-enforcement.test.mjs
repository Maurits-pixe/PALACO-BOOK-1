import test from 'node:test';
import assert from 'node:assert/strict';
import {checkWorkerMembership,verifyIndependentlyObservedCgroup} from '../scripts/independent-cgroup-enforcement.mjs';
test('phase 278 strict unified worker membership parsing',()=>{
  assert.equal(checkWorkerMembership('0::/palaco/worker\n','/palaco/worker'),true);
  for(const text of ['0::/palaco','0::/palaco/worker-extra','1:memory:/palaco/worker','0::/palaco/worker\n1:cpu:/other',''])
    assert.throws(()=>checkWorkerMembership(text,'/palaco/worker'),/membership mismatch/);
  for(const group of ['/','relative','/palaco/../worker','/palaco//worker','/palaco/./worker'])
    assert.throws(()=>checkWorkerMembership('0::'+group,group),/Invalid worker cgroup path/);
});
test('phase 278 refuses execution without valid external resource placement',async()=>{
  const run=(group,digest='a'.repeat(64),path='missing')=>verifyIndependentlyObservedCgroup(path,'missing',digest,group);
  await assert.rejects(run('/palaco','bad'),/Invalid worker digest/);
  await assert.rejects(run('/palaco',undefined,''),/Invalid worker path/);
  if(process.platform==='linux'){
    await assert.rejects(run('/'),/Invalid worker cgroup path/);
    await assert.rejects(run('/palaco-phase-278-nonexistent-group'),/membership mismatch/);
  }else await assert.rejects(run('/palaco'),/Unsupported worker cgroup platform/);
});
