import test from 'node:test';
import assert from 'node:assert/strict';
import {checkXDigestContracts,checkXBindings,buildIntegratedAssuranceX} from '../scripts/integrated-constitutional-assurance-x.mjs';
test('phase 290 rejects substitution across original evidence layers',()=>{
  const h=i=>String(i).repeat(64),guard={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'};
  const expected={commit:'a'.repeat(40),repository:'Maurits-pixe/PALACO-BOOK-1',artifactDigest:h(1),distributionPin:h(2)};
  const reports=[
    {custodyDigest:h(3),temporalDigest:h(4),monitorCheckpointDigest:h(5),snapshotDigest:h(6)},
    {custodyDigest:h(3)},{causalDigest:h(4)},
    {commit:expected.commit,repository:expected.repository,artifactDigest:h(1)},
    {commit:expected.commit,reportDigest:h(1)},{digest:h(5)},{digest:h(6)},{digest:h(2)}
  ].map(r=>({...r,...guard}));
  assert.doesNotThrow(()=>checkXBindings(...reports,expected));
  for(let i=0;i<reports.length;i++)for(const key of Object.keys(reports[i])){
    const altered=reports.map((r,j)=>j===i?{...r,[key]:h(9)}:r);
    assert.throws(()=>checkXBindings(...altered,expected),/X .* mismatch/);
  }
});
test('phase 290 captures bounded evidence without executing getters or proxy traps',async()=>{
  const run=a=>buildIntegratedAssuranceX(a,'a'.repeat(64));
  await assert.rejects(run(new Proxy({},{})),/Invalid X input/);
  const cyclic={};cyclic.self=cyclic;
  await assert.rejects(run(cyclic),/Invalid X input/);
  const accessor={};Object.defineProperty(accessor,'roots',{get(){throw Error('must not execute');}});
  await assert.rejects(run(accessor),/Missing X field/);
  await assert.rejects(run({roots:['one']}),/Invalid X tuple/);
  await assert.rejects(run({roots:Array(8).fill('')}),/Invalid X root/);
  await assert.rejects(run({['__proto__']:1}),/Invalid X key/);
  await assert.rejects(run({arr:Object.assign([1],{extra:true})}),/Invalid X array/);
  await assert.rejects(run({field:'x'.repeat(12582913)}),/X field limit/);
});

test('phase 291 refuses missing, inherited or malformed digest contracts even when both sides agree',()=>{
  const h='a'.repeat(64),guard={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'};
  const expected={commit:'a'.repeat(40),repository:'Maurits-pixe/PALACO-BOOK-1',artifactDigest:h,distributionPin:h};
  const reports=[
    {custodyDigest:h,temporalDigest:h,monitorCheckpointDigest:h,snapshotDigest:h,workerEvidenceDigest:h},
    {custodyDigest:h},{causalDigest:h},{commit:expected.commit,repository:expected.repository,artifactDigest:h},
    {commit:expected.commit,reportDigest:h},{},{},{}
  ].map(r=>({...r,digest:h,...guard}));
  assert.doesNotThrow(()=>checkXDigestContracts(...reports,expected));
  for(let i=0;i<reports.length;i++){
    for(const k of Object.keys(reports[i]).filter(k=>k==='digest'||k.endsWith('Digest'))){
      const changed=reports.map(r=>({...r}));delete changed[i][k];
      assert.throws(()=>checkXDigestContracts(...changed,expected),/Missing X field/);
      changed[i][k]='invalid';
      assert.throws(()=>checkXDigestContracts(...changed,expected),/Invalid X digest/);
    }
  }
  const changed=reports.map(r=>({...r}));delete changed[0].custodyDigest;delete changed[1].custodyDigest;
  assert.throws(()=>checkXDigestContracts(...changed,expected),/Missing X field/);
  const inherited=reports.map(r=>({...r}));inherited[0]=Object.create(reports[0]);
  assert.throws(()=>checkXDigestContracts(...inherited,expected),/Missing X field/);
  const accessor=reports.map(r=>({...r}));Object.defineProperty(accessor[0],'digest',{get(){throw Error('must not execute');}});
  assert.throws(()=>checkXDigestContracts(...accessor,expected),/Missing X field/);
  assert.throws(()=>checkXDigestContracts(...reports,{...expected,commit:'main'}),/Invalid X expected provenance/);
});
