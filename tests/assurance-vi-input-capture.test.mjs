import test from 'node:test';
import assert from 'node:assert/strict';
import { buildIntegratedAssuranceVI } from '../scripts/integrated-constitutional-assurance-vi.mjs';
const h='a'.repeat(64),k='b'.repeat(88),s='c'.repeat(128);
const base={registry:['x',h,1,k,h,s],revocation:['x',h,'y',s],
  independence:['x',h,s,k,h],storage:['x',h,1,s],checkpoint:['x',h,'y',s],
  history:[h],bundles:[],spent:[],transitionFingerprint:h,issuance:[]};
const input={base,rotation:[h,s,s,base.registry,base.revocation,'x',s],
  roster:['x',h,'y',h,s],freshness:['x',s,h,1],quorum:[2,[[h,s]]],
  issuancePins:[],snapshotDigest:h};
const check=(b=base,other={})=>buildIntegratedAssuranceVI('/nonexistent-evidence','/nonexistent-issuance',{...input,base:b,...other});
test('phase 251 captures only bounded own primitive operational evidence before verification',()=>{
  assert.throws(()=>check({...base,registry:['x',h,1,k,h,{}]}),/Invalid operational primitive/);
  assert.throws(()=>check({...base,checkpoint:['x'.repeat(720001),h,'y',s]}),/primitive size limit/);
  assert.throws(()=>check({...base,checkpoint:['é'.repeat(360001),h,'y',s]}),/primitive size limit/);
  assert.throws(()=>check({...base,storage:['x',h,NaN,s]}),/Invalid operational integer/);
  assert.throws(()=>check({...base,history:[h,h]}),/Duplicate operational inventory/);
  assert.throws(()=>check({...base,bundles:[h,h]}),/Duplicate operational inventory/);
  assert.throws(()=>check({...base,history:new Proxy([h],{})}),/Invalid operational list/);
  assert.throws(()=>check(new Proxy(base,{})),/Invalid operational input/);
  const accessor={...base};Object.defineProperty(accessor,'bundles',{get(){throw Error('must not invoke');}});
  assert.throws(()=>check(accessor),/Missing operational input/);
  const array=[h];Object.defineProperty(array,'0',{get(){throw Error('must not invoke');}});
  assert.throws(()=>check({...base,history:array}),/Missing operational input/);
  assert.throws(()=>check(base,{freshness:['x',s,h,{}]}),/Invalid operational primitive/);
  assert.throws(()=>check(base,{roster:['x',h,'y',h,new String(s)]}),/Invalid operational primitive/);
  assert.throws(()=>check(base,{quorum:[2.5,[[h,s]]]}),/Invalid operational integer/);
  assert.throws(()=>check(base,{rotation:[h,s,s,base.registry,base.revocation,{},s]}),/Invalid operational primitive/);
});
