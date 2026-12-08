import test from 'node:test';
import assert from 'node:assert/strict';
import { validateAggregateResourceBudget, validateAggregateInventoryBudget } from '../scripts/aggregate-resource-assurance.mjs';
import { inspectCrashRecovery } from '../scripts/crash-recovery-assurance.mjs';

test('phase 239 bounds aggregate bytes, reads, signatures and replay passes before filesystem access',()=>{
  const base=validateAggregateResourceBudget(1,1,1);
  // Two base incident reads, two bundle incident reads, one base spent read,
  // one bundle spent read and one full-state read.
  assert.equal(base.reads,7);
  assert.equal(base.signatures,5);
  assert.equal(base.authorization,'DENY');
  assert.equal(base.recoveryExecution,'BLOCKED');
  assert.ok(Object.isFrozen(base.limits));
  const two=validateAggregateResourceBudget(1,1,1,2);
  assert.equal(two.reads,2*base.reads);
  assert.equal(two.bytes,2*base.bytes);
  assert.equal(two.signatures,2*base.signatures);
  assert.throws(()=>validateAggregateResourceBudget(1,100,100),/Aggregate verification/);
  assert.throws(()=>validateAggregateResourceBudget(10000,10000,10000),/Cumulative/);
  assert.throws(()=>validateAggregateResourceBudget(1,1,1,3),/Invalid/);
  assert.throws(()=>validateAggregateResourceBudget(1,1,1,0),/Invalid/);
  for(const n of [-1,0.5,NaN,Infinity,'1',10001])
    assert.throws(()=>validateAggregateResourceBudget(n,1,1),/Invalid/);
  assert.throws(()=>validateAggregateInventoryBudget(new Proxy([],{}),[],[]),/Invalid/);
  assert.throws(()=>inspectCrashRecovery('', '', 1, '', '/nonexistent-palaco-root', ['a'.repeat(64)],1,'b'.repeat(64),'c'.repeat(64),Array(100).fill('d'.repeat(64)),Array(100).fill('e'.repeat(64))),/Aggregate verification/);
  assert.throws(()=>inspectCrashRecovery('', '', 1, '', '/nonexistent-palaco-root', [],1,'b'.repeat(64),'c'.repeat(64),[],[]),/Aggregate history count mismatch/);
});
