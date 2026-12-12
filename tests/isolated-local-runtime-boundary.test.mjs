import test from 'node:test';
import assert from 'node:assert/strict';
import {checkRuntimeBoundaryPolicy,inspectLocalRuntimeBoundary,verifyLocalRuntimeBoundary} from '../scripts/isolated-local-runtime-boundary.mjs';
const status=['Name:\tfixture','Uid:\t1000 1000 1000 1000','Gid:\t1000 1000 1000 1000','NoNewPrivs:\t1','Seccomp:\t2',
  ...['CapInh','CapPrm','CapEff','CapBnd','CapAmb'].map(k=>k+':\t'+'0'.repeat(16))].join('\n');
const input={status,network:'net:[123]',observerNetwork:'net:[456]'};
test('phase 317 strict process privilege and namespace policy',()=>{
  const r=checkRuntimeBoundaryPolicy(input);
  assert.equal(r.uid,'1000');assert.equal(r.seccompMode,2);assert.equal(r.noNewPrivileges,true);
  assert.throws(()=>checkRuntimeBoundaryPolicy({...input,network:input.observerNetwork}),/not distinct/);
  assert.throws(()=>checkRuntimeBoundaryPolicy({...input,network:'invalid'}),/namespace identity/);
  for(const [a,b] of [['NoNewPrivs:\t1','NoNewPrivs:\t0'],['Seccomp:\t2','Seccomp:\t0']])
    assert.throws(()=>checkRuntimeBoundaryPolicy({...input,status:status.replace(a,b)}),/privilege or seccomp/);
  for(const k of ['CapInh','CapPrm','CapEff','CapBnd','CapAmb'])
    assert.throws(()=>checkRuntimeBoundaryPolicy({...input,status:status.replace(k+':\t'+'0'.repeat(16),k+':\t'+'0'.repeat(15)+'1')}),/capability policy/);
  for(const k of ['Uid','Gid'])for(const ids of ['0 0 0 0','1000 1001 1000 1000'])
    assert.throws(()=>checkRuntimeBoundaryPolicy({...input,status:status.replace(k+':\t1000 1000 1000 1000',k+':\t'+ids)}),/credential policy/);
  assert.throws(()=>checkRuntimeBoundaryPolicy({...input,status:status+'\nSeccomp: 2'}),/Duplicate process status/);
  assert.throws(()=>checkRuntimeBoundaryPolicy(new Proxy(input,{})),/Invalid runtime boundary input/);
  const accessor={...input};Object.defineProperty(accessor,'status',{get(){throw Error('must not execute');}});
  assert.throws(()=>checkRuntimeBoundaryPolicy(accessor),/Missing runtime boundary field/);
});
test('phase 317 invalid targets and pins are rejected before kernel observation',()=>{
  const pin='a'.repeat(64);
  for(const pid of [0,-1,1.5,process.pid,2147483648])
    assert.throws(()=>inspectLocalRuntimeBoundary(pid,'/fixture',pin),/Invalid runtime inspection target/);
  assert.throws(()=>verifyLocalRuntimeBoundary(1,'/fixture',pin,'invalid'),/Invalid runtime boundary pin/);
  if(process.platform==='linux')for(const group of ['/','/../fixture','/fixture/..','relative'])
    assert.throws(()=>inspectLocalRuntimeBoundary(1,group,pin),/Invalid runtime cgroup path/);
});
