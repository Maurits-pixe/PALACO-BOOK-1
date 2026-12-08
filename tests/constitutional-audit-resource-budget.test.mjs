import test from 'node:test';
import assert from 'node:assert/strict';
import { validateAuditResourceBudget, auditConstitutionalEvidence } from '../scripts/constitutional-evidence-audit.mjs';

test('phase 231 cumulative audit work budget is bounded before any filesystem access', () => {
  assert.equal(validateAuditResourceBudget(0,0,0),0);
  assert.equal(validateAuditResourceBudget(10000,0,0),20000);
  assert.equal(validateAuditResourceBudget(100, 960, 920),100000);
  assert.throws(()=>validateAuditResourceBudget(100,960,921),/Cumulative/);
  assert.throws(()=>validateAuditResourceBudget(10000,10000,10000),/Cumulative/);
  for(const n of [-1,0.5,NaN,Infinity,10001,'1'])
    assert.throws(()=>validateAuditResourceBudget(n,0,0),/Invalid/);
  const ids=Array.from({length:10000},(_,i)=>i.toString(16).padStart(64,'0'));
  assert.throws(()=>auditConstitutionalEvidence('/nonexistent-palaco-audit-path',ids,10000,'a'.repeat(64),'b'.repeat(64),ids,ids),/Cumulative/);
});
