import test from 'node:test';
import assert from 'node:assert/strict';
import { buildIntegratedAssuranceV } from '../scripts/integrated-constitutional-assurance-v.mjs';
const h='a'.repeat(64), k='b'.repeat(88), s='c'.repeat(128);
const input={registry:['x',h,1,k,h,s],checkpoint:['x',h,'y',s],
  revocation:['x',h,'y',s],independence:['x',h,s,k,h],
  storage:['x',h,1,s],history:[h],bundles:[],spent:[],
  transitionFingerprint:h,issuance:[]};
const check=override=>buildIntegratedAssuranceV('/nonexistent-palaco-root',{...input,...override});
test('phase 241 rejects oversized or nonprimitive signed fields before downstream verification',()=>{
  assert.throws(()=>check({registry:['x'.repeat(50001),h,1,k,h,s]}),/envelope size/);
  assert.throws(()=>check({registry:['é'.repeat(25001),h,1,k,h,s]}),/envelope size/);
  assert.throws(()=>check({checkpoint:['x',h,'y'.repeat(1025),s]}),/envelope size/);
  assert.throws(()=>check({revocation:['x'.repeat(700001),h,'y',s]}),/envelope size/);
  assert.throws(()=>check({independence:['x',h,{},k,h]}),/hex field/);
  assert.throws(()=>check({storage:['x',h,0,s]}),/generation/);
  assert.throws(()=>check({transitionFingerprint:{toString(){throw Error('must not coerce');}}}),/hex field/);
  assert.throws(()=>check({history:[h,h]}),/Duplicate assurance/);
  assert.throws(()=>check({bundles:[h,h]}),/Duplicate assurance/);
  assert.throws(()=>check({spent:[h],issuance:[['x'.repeat(2049),h,s]]}),/envelope size/);
  assert.throws(()=>check({history:new Proxy([h],{})}),/Invalid assurance list/);
  const fields={...input};Object.defineProperty(fields,'registry',{get(){throw Error('must not invoke');}});
  assert.throws(()=>buildIntegratedAssuranceV('/nonexistent-palaco-root',fields),/Missing assurance input/);
});
