import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectApplicationSourceInventory} from '../scripts/application-source-inventory.mjs';
import {collectDistributionSource} from '../scripts/distribution-source-equivalence.mjs';
import {encodeLocalAcceptanceCases} from '../scripts/local-functional-acceptance.mjs';
import {checkXIIIOriginalBindings,verifyXIIISourceProjection,encodeAssuranceXIII,buildIntegratedAssuranceXIII} from '../scripts/integrated-constitutional-assurance-xiii.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const h=c=>c.repeat(64),commit='c'.repeat(40);
function fixture(){
  const pin=h('a'),dist=['manifest',pin,1,'portable',pin,pin,'d'.repeat(88),'e'.repeat(128)];
  const roots=Array(8).fill('/repo'),crash=Array(10).fill(pin);crash[8]={commit};
  const x={roots,distribution:dist,ix:{custody:Array(5).fill(pin),viii:{vii:{expectedCommit:commit,crash}}}};
  const runtime=Array(8).fill(pin),sync=Array(5).fill(pin),recovery=Array(9).fill(pin);
  runtime[6]=Array(8).fill(pin);runtime[6][5]=commit;
  runtime[7]=[roots[6],commit,pin,roots[7],[...dist]];
  sync[0]=Array(7).fill(pin);
  const bytes=Buffer.from('fixture only');
  const archive=[bytes,sha(bytes),commit,pin,pin,pin,...dist.slice(2)];
  const reproduction=[roots[6],commit,pin,h('2'),h('3'),pin,...dist.slice(2,6)];
  const cases=[['HOME','/',200,'text/html',1,pin]],casePin=encodeLocalAcceptanceCases(cases).digest;
  return {xii:{xi:{context:pin,x,readiness:[pin,runtime,sync,recovery,pin]},
    candidate:[pin,pin,archive,reproduction,[],[],pin,'/vault',[],pin],candidatePin:pin},
    operational:{context:pin,build:['/repo',commit,h('1'),h('2'),h('3'),pin,'/cache','/a','/b',h('5'),h('6'),h('7')],
      graph:['/repo',commit,h('1'),h('8')],native:[h('6'),[],h('9')],runtime:[123,'/fixture',h('7'),h('b')],
      acceptance:[8080,h('7'),h('b'),cases,casePin],acceptancePin:h('d')},operationalPin:h('e')};
}
test('phase 320 original cross-scope bindings before I/O',async()=>{
  const a=fixture(),e=checkXIIIOriginalBindings(a);
  assert.notEqual(e.scriptSource,e.applicationSource);
  assert.equal(e.commit,commit);
  for(const mutate of [v=>v.operational.context=h('f'),v=>{v.operational.build[1]='f'.repeat(40);v.operational.graph[1]='f'.repeat(40);},
    v=>v.operational.build[5]=h('f'),v=>{v.operational.build[0]='/other';v.operational.graph[0]='/other';},
    v=>v.operational.build[3]=h('f'),v=>v.operational.build[4]=h('f')]){
    const b=fixture();mutate(b);
    await assert.rejects(buildIntegratedAssuranceXIII(b,h('a')),/XIII original evidence binding mismatch/);
  }
  await assert.rejects(buildIntegratedAssuranceXIII(new Proxy(a,{}),h('a')),/Invalid XIII input/);
});
test('phase 320 exact historical source projection from a real Git repository',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-projection-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');mkdirSync(join(root,'scripts'));mkdirSync(join(root,'src'));
    writeFileSync(join(root,'scripts/a.mjs'),'export {};');writeFileSync(join(root,'src/page.tsx'),'export {};');
    writeFileSync(join(root,'scripts/helper.ts'),'export {};');
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const head=git('rev-parse','HEAD').trim(),s=collectDistributionSource(root,head),a=collectApplicationSourceInventory(root,head);
    const p=verifyXIIISourceProjection(root,head,s.digest,a.digest);
    assert.equal(p.scriptCount,1);assert.equal(p.fileCount,3);assert.notEqual(s.digest,a.digest);
    assert.throws(()=>verifyXIIISourceProjection(root,head,a.digest,a.digest),/script inventory pin mismatch/);
    assert.throws(()=>verifyXIIISourceProjection(root,head,s.digest,s.digest),/inventory commitment mismatch/);
    writeFileSync(join(root,'scripts/a.mjs'),'uncommitted');
    assert.equal(verifyXIIISourceProjection(root,head,s.digest,a.digest).digest,p.digest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
test('phase 320 preserves either quarantine and all evidence anchors',()=>{
  const e=checkXIIIOriginalBindings(fixture());
  const guard={context:e.context,commit:e.commit,dependencyDigest:e.dependency,governance:'HOLD',authorization:'DENY',
    recoveryExecution:'BLOCKED',certification:'NOT_CERTIFIED',disposition:'REVIEW_ONLY'};
  const b={...guard,digest:h('a'),sourceDigest:e.scriptSource,archiveDigest:e.archive,manifestDigest:e.manifest,
    candidateDigest:e.candidate,reportIdentity:'RUN_SPECIFIC',openConditions:['HISTORICAL_TRUST']};
  const o={...guard,digest:e.operationalPin,sourceDigest:e.applicationSource,graphDigest:e.graph,packageReportDigest:e.packages,
    nativeDigest:e.native,buildReportDigest:e.build,runtimeBoundaryDigest:e.runtime,acceptanceDigest:e.acceptance,
    readiness:'TECHNICAL_REVIEW_ONLY',openConditions:['DATABASE_PERSISTENCE']};
  const encoded=JSON.stringify([1,e.commit,e.scriptSource,e.applicationSource,1,3]);
  const p={encoded,digest:sha('PALACO-BOOK1-XIII-SOURCE-PROJECTION-V1\0'+encoded),commit:e.commit,
    scriptSourceDigest:e.scriptSource,applicationSourceDigest:e.applicationSource,scriptCount:1,fileCount:3};
  const encode=(x=b,y=o,z=p)=>JSON.parse(encodeAssuranceXIII(e,x,y,z));
  assert.equal(encode()[14],'REVIEW_ONLY');
  assert.equal(encode({...b,disposition:'QUARANTINE_REQUIRED'})[14],'QUARANTINE_REQUIRED');
  assert.equal(encode(b,{...o,disposition:'QUARANTINE_REQUIRED'})[14],'QUARANTINE_REQUIRED');
  assert.ok(encode()[15].includes('HISTORICAL_TRUST'));assert.ok(encode()[15].includes('DATABASE_PERSISTENCE'));
  assert.deepEqual(encode().slice(-5),['DRAFT','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
  assert.throws(()=>encode(b,{...o,sourceDigest:e.scriptSource}),/report binding mismatch/);
  assert.throws(()=>encode(b,{...o,digest:h('f')}),/report binding mismatch/);
  assert.throws(()=>encode({...b,authorization:'ALLOW'}),/governance mismatch/);
  assert.throws(()=>encode(b,o,{...p,digest:h('f')}),/projection commitment mismatch/);
});
