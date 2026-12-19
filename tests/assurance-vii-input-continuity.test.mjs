import test from 'node:test';
import assert from 'node:assert/strict';
import { buildIntegratedAssuranceVII } from '../scripts/integrated-constitutional-assurance-vii.mjs';
const h='a'.repeat(64),s='b'.repeat(128),k='c'.repeat(88);
const base={registry:['x',h,1,k,h,s],revocation:['x',h,'y',s],independence:['x',h,s,k,h],
  storage:['x',h,1,s],checkpoint:['x',h,'y',s],history:[h],bundles:[],spent:[],
  transitionFingerprint:h,issuance:[]};
const roster=['x',h,'y',h,s];
const operational={base,rotation:[h,s,s,base.registry,base.revocation,'x',s],roster,
  freshness:['x',s,h,1],quorum:[2,[[h,s],[h,s]]],issuancePins:[],snapshotDigest:h};
const expected={repository:'Maurits-pixe/PALACO-BOOK-1',repositoryId:1,commit:'a'.repeat(40),
  workflowId:2,runId:3,attempt:1,artifactId:4,artifactDigest:h,size:64,signer:h,provenanceDigest:h};
const input={operational,migration:[h,s,s,roster],revocationFreshness:['x',h,s,h,2,h],
  observations:[[h,h,s],[h,h,s],h],crash:['x',h,s,k,h,'x',s,k,expected,'artifact'],
  markerDigest:h,expectedCommit:'a'.repeat(40)};
const check=(patch={},root='missing')=>buildIntegratedAssuranceVII(root,'missing','missing',{...input,...patch});
test('phase 261 captures bounded own-data evidence before cryptographic or filesystem verification',()=>{
  assert.throws(()=>check({operational:new Proxy(operational,{})}),/Invalid VII input/);
  const accessor={...expected};Object.defineProperty(accessor,'runId',{get(){throw Error('must not invoke');}});
  const crash=[...input.crash];crash[8]=accessor;
  assert.throws(()=>check({crash}),/Missing VII input/);
  const observation=[h,h,s];Object.defineProperty(observation,'0',{get(){throw Error('must not invoke');}});
  assert.throws(()=>check({observations:[observation,input.observations[1],h]}),/Missing VII input/);
  assert.throws(()=>check({migration:[h,s,s,new Proxy(roster,{})]}),/Invalid VII tuple/);
  assert.throws(()=>check({revocationFreshness:['x',h,s,h,NaN,h]}),/Invalid VII primitive/);
  assert.throws(()=>check({markerDigest:new String(h)}),/Invalid VII primitive/);
  assert.throws(()=>check({operational:{...operational,base:{...base,history:new Proxy([h],{})}}}),/Invalid VII list/);
  assert.throws(()=>check({operational:{...operational,base:{...base,history:Array(10001).fill(h)}}}),/Invalid VII list/);
  assert.throws(()=>check({revocationFreshness:['x'.repeat(720001),h,s,h,2,h]}),/VII field size limit/);
  assert.throws(()=>check({revocationFreshness:['é'.repeat(360001),h,s,h,2,h]}),/VII field size limit/);
  assert.throws(()=>check({operational:{...operational,base:{...base,history:Array(13).fill('x'.repeat(700000))}}}),/VII aggregate input limit/);
  assert.throws(()=>check({},''),/Invalid VII root/);
  assert.throws(()=>check({},'a\0b'),/Invalid VII root/);
});
