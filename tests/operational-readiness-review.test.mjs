import test from 'node:test';
import assert from 'node:assert/strict';
import {encodeLocalAcceptanceCases} from '../scripts/local-functional-acceptance.mjs';
import {checkOperationalReadinessBindings,encodeOperationalReadiness,reviewOperationalReadiness} from '../scripts/operational-readiness-review.mjs';
const h=c=>c.repeat(64),commit='c'.repeat(40);
function fixture(){
  const cases=[['HOME','/',200,'text/html',1,h('1')]],casePin=encodeLocalAcceptanceCases(cases).digest;
  return {context:h('a'),build:['/repo',commit,h('1'),h('2'),h('3'),h('4'),'/cache','/a','/b',h('5'),h('6'),h('7')],
    graph:['/repo',commit,h('1'),h('8')],native:[h('6'),[],h('9')],runtime:[123,'/fixture',h('7'),h('b')],
    acceptance:[8080,h('7'),h('b'),cases,casePin],acceptancePin:h('d')};
}
test('phase 319 rejects divergent original evidence before I/O',async()=>{
  const a=fixture(),e=checkOperationalReadinessBindings(a);
  assert.equal(e.commit,commit);assert.equal(e.acceptance,h('d'));
  for(const mutate of [v=>v.graph[0]='/other',v=>v.graph[1]='d'.repeat(40),v=>v.graph[2]=h('f'),
    v=>v.native[0]=h('f'),v=>v.runtime[2]=h('f'),v=>v.acceptance[1]=h('f'),v=>v.acceptance[2]=h('f')]){
    const b=fixture();mutate(b);
    assert.throws(()=>checkOperationalReadinessBindings(b),/original evidence binding mismatch/);
    await assert.rejects(reviewOperationalReadiness(b),/original evidence binding mismatch/);
  }
  const b=fixture();b.acceptance[4]=h('f');
  await assert.rejects(reviewOperationalReadiness(b),/case set mismatch/);
  await assert.rejects(reviewOperationalReadiness(new Proxy(a,{})),/Invalid readiness input/);
  const c=fixture();Object.defineProperty(c,'graph',{get(){throw Error('must not execute');}});
  await assert.rejects(reviewOperationalReadiness(c),/Missing readiness field/);
});
test('phase 319 report composition preserves quarantine and all authorization denials',()=>{
  const e=checkOperationalReadinessBindings(fixture());
  const guard={governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'};
  const p={
    source:{...guard,digest:e.source,commit,scope:'ALL_TRACKED_REGULAR_FILES'},
    graph:{...guard,digest:e.graph,commit,sourceDigest:e.source,unresolvedCount:0,parseIssueCount:0,cycleResidualCount:0},
    packages:{...guard,digest:e.packages,commit,dependencyDigest:e.dependency,integrity:'PINNED_COMPRESSED_BYTES_MATCH'},
    native:{...guard,digest:e.native,packageReportDigest:e.packages,coverage:'EXACT_SUPPLIED_INVENTORY_ONLY'},
    build:{...guard,digest:e.build,commit,sourceDigest:e.source,packageReportDigest:e.packages,toolchainDigest:e.toolchain,reproducibility:'TWO_SUPPLIED_OUTPUT_TREES_MATCH'},
    runtime:{...guard,digest:e.runtime,buildReportDigest:e.build,resourcePolicy:'KERNEL_CONFIGURED_LIMITS_OBSERVED',networkNamespace:'DISTINCT_AT_TWO_OBSERVATIONS'},
    acceptance:{...guard,digest:e.acceptance,buildReportDigest:e.build,runtimeBoundaryDigest:e.runtime,caseSetDigest:e.cases,acceptance:'PINNED_LOOPBACK_HTTP_RESPONSES_MATCH'}
  };
  const encode=(v=p)=>JSON.parse(encodeOperationalReadiness(e,v));
  assert.equal(encode()[16],'REVIEW_ONLY');
  assert.equal(encode({...p,graph:{...p.graph,unresolvedCount:1}})[16],'QUARANTINE_REQUIRED');
  assert.equal(encode({...p,graph:{...p.graph,parseIssueCount:1}})[16],'QUARANTINE_REQUIRED');
  assert.ok(encode()[17].includes('LOADED_BUILD_IDENTITY'));
  assert.deepEqual(encode().slice(-4),['NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
  for(const k of Object.keys(p)){
    assert.throws(()=>encode({...p,[k]:{...p[k],digest:h('f')}}),/report pin mismatch/);
    assert.throws(()=>encode({...p,[k]:{...p[k],authorization:'ALLOW'}}),/governance mismatch/);
  }
  assert.throws(()=>encode({...p,acceptance:{...p.acceptance,runtimeBoundaryDigest:h('f')}}),/report binding mismatch/);
  assert.throws(()=>encode({...p,build:{...p.build,commit:'d'.repeat(40)}}),/commit mismatch/);
  assert.throws(()=>encode({...p,graph:{...p.graph,unresolvedCount:-1}}),/graph counter/);
});
