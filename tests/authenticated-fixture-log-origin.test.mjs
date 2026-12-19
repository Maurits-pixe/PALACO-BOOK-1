import test from 'node:test';
import assert from 'node:assert/strict';
import {checkFixtureOriginMetadata,checkLogDownloadLocation,retrieveFixtureOrigin} from '../scripts/authenticated-fixture-log-origin.mjs';
const commit='a'.repeat(40),pin='b'.repeat(64),host='fixture.blob.core.windows.net';
const root='https://api.github.com/repos/Maurits-pixe/PALACO-BOOK-1';
function metadata(){return [
 {id:123,head_sha:commit,run_attempt:2,workflow_id:365849484,repository:{full_name:'Maurits-pixe/PALACO-BOOK-1'},status:'completed',conclusion:'success',path:'.github/workflows/ci.yml'},
 {id:456,run_id:123,head_sha:commit,run_attempt:2,name:'verify',status:'completed',conclusion:'success',run_url:root+'/actions/runs/123'}
];}
function check(m){return checkFixtureOriginMetadata(...m,commit,123,456,2);}
test('phase 332.1 canonical successful workflow and job binding',()=>{
 assert.deepEqual(JSON.parse(check(metadata())),[1,commit,123,456,2,365849484,'verify','completed','success']);
});
for(const [name,index,key,value] of [
 ['run identity',0,'id',124],['run commit',0,'head_sha','c'.repeat(40)],['run attempt',0,'run_attempt',1],
 ['workflow identity',0,'workflow_id',1],['repository identity',0,'repository',{full_name:'other/repo'}],
 ['run status',0,'status','in_progress'],['run conclusion',0,'conclusion','failure'],['workflow path',0,'path','other.yml'],
 ['job identity',1,'id',457],['job parent run',1,'run_id',124],['job commit',1,'head_sha','c'.repeat(40)],
 ['job attempt',1,'run_attempt',1],['job name',1,'name','other'],['job status',1,'status','queued'],
 ['job conclusion',1,'conclusion','cancelled'],['job run URL',1,'run_url','https://example.com/123']
])test('phase 332.1 rejects '+name,()=>{const m=metadata();m[index][key]=value;assert.throws(()=>check(m),/metadata mismatch/);});
test('phase 332.1 accepts exact approved download host and preserves signed query',()=>{
 const u=checkLogDownloadLocation('https://'+host+'/logs/job?sig=example',host);
 assert.equal(u.hostname,host);assert.equal(u.search,'?sig=example');
});
for(const [name,url] of [
 ['insecure scheme','http://'+host+'/logs'],['foreign host','https://example.com/logs'],
 ['suffix confusion','https://'+host+'.example.com/logs'],['userinfo','https://user@'+host+'/logs'],
 ['password','https://user:pass@'+host+'/logs'],['nonstandard port','https://'+host+':444/logs'],
 ['fragment','https://'+host+'/logs#fragment'],['empty path','https://'+host+'/'],
 ['oversize','https://'+host+'/'+ 'x'.repeat(16384)]
])test('phase 332.1 rejects redirect '+name,()=>assert.throws(()=>checkLogDownloadLocation(url,host),/Invalid log download location/));
test('phase 332.1 rejects nonapproved host policy',()=>{
 for(const h of ['api.github.com','localhost','127.0.0.1','example.com','blob.core.windows.net'])
  assert.throws(()=>checkLogDownloadLocation('https://'+h+'/logs',h),/Invalid download host policy/);
});
test('phase 332.1 preflight rejects invalid pins before networking',async()=>{
 await assert.rejects(retrieveFixtureOrigin(commit,123,456,2,'bad',pin,host,pin),/Invalid origin pin/);
});
test('phase 332.1 preflight rejects invalid identity before networking',async()=>{
 await assert.rejects(retrieveFixtureOrigin(commit,0,456,2,pin,pin,host,pin),/Invalid origin identity/);
});
test('phase 332.1 preflight rejects credential header injection before networking',async()=>{
 await assert.rejects(retrieveFixtureOrigin(commit,123,456,2,pin,pin,host,pin,'bad\r\nInjected: value'),/Invalid GitHub credential/);
});
