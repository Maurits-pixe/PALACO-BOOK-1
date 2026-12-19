import test from 'node:test';
import assert from 'node:assert/strict';
import { checkCIProviderMetadata,verifyLiveCIProvider } from '../scripts/live-ci-provider-authentication.mjs';
const pins={repository:'Maurits-pixe/PALACO-BOOK-1',repositoryId:1,commit:'a'.repeat(40),
  workflowId:2,runId:3,attempt:1,artifactId:4,artifactDigest:'b'.repeat(64),size:64};
const run={id:3,workflow_id:2,run_attempt:1,head_sha:pins.commit,status:'completed',conclusion:'success',
  repository:{id:1,full_name:pins.repository}};
const artifact={id:4,expired:false,size_in_bytes:64,digest:'sha256:'+pins.artifactDigest,
  workflow_run:{id:3,repository_id:1,head_sha:pins.commit}};
test('phase 262 matches exact provider metadata and fails closed on substitutions',async()=>{
  assert.equal(checkCIProviderMetadata(run,artifact,pins),true);
  for(const [key,value] of [['id',5],['workflow_id',5],['run_attempt',2],['head_sha','c'.repeat(40)],['status','in_progress'],['conclusion','failure']])
    assert.throws(()=>checkCIProviderMetadata({...run,[key]:value},artifact,pins),/metadata mismatch/);
  assert.throws(()=>checkCIProviderMetadata({...run,repository:{...run.repository,id:2}},artifact,pins),/metadata mismatch/);
  assert.throws(()=>checkCIProviderMetadata({...run,repository:{...run.repository,full_name:'other/repo'}},artifact,pins),/metadata mismatch/);
  for(const [key,value] of [['id',5],['expired',true],['size_in_bytes',65],['digest','sha256:'+'c'.repeat(64)]])
    assert.throws(()=>checkCIProviderMetadata(run,{...artifact,[key]:value},pins),/metadata mismatch/);
  for(const [key,value] of [['id',5],['repository_id',2],['head_sha','c'.repeat(40)]])
    assert.throws(()=>checkCIProviderMetadata(run,{...artifact,workflow_run:{...artifact.workflow_run,[key]:value}},pins),/metadata mismatch/);
  const missing={...artifact};delete missing.digest;
  assert.throws(()=>checkCIProviderMetadata(run,missing,pins),/Missing provider field/);
  assert.throws(()=>checkCIProviderMetadata(new Proxy(run,{}),artifact,pins),/Invalid provider object/);
  const getter={...artifact};Object.defineProperty(getter,'digest',{get(){throw Error('must not invoke');}});
  assert.throws(()=>checkCIProviderMetadata(run,getter,pins),/Missing provider field/);
  await assert.rejects(verifyLiveCIProvider('','','',{},'missing','bad'),/Invalid provider TLS pin/);
  await assert.rejects(verifyLiveCIProvider('','','',{},'missing','a'.repeat(64),'bad\ncredential'),/Invalid provider credential/);
});
