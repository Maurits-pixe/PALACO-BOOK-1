// Phase 332: read-only GitHub Actions origin retrieval with explicit TLS pins.
// No signed GitHub attestation, independent execution or production authority.
import {request} from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {createHash,X509Certificate} from 'node:crypto';
import {TextDecoder} from 'node:util';
import {reviewFixtureDiagnosticLog} from './fixture-diagnostic-evidence-review.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const API='api.github.com';
const ROOT='https://api.github.com/repos/Maurits-pixe/PALACO-BOOK-1';
function pin(v,n=64){if(typeof v!=='string'||v.length!==n||/[^a-f0-9]/.test(v))throw Error('Invalid origin pin');return v;}
function positive(v){if(!Number.isSafeInteger(v)||v<=0)throw Error('Invalid origin identity');return v;}
export function checkLogDownloadLocation(location,downloadHost){
 if(typeof downloadHost!=='string'||downloadHost.length>253||!(/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.blob\.core\.windows\.net$/.test(downloadHost)||downloadHost==='results-receiver.actions.githubusercontent.com'))throw Error('Invalid download host policy');
 if(typeof location!=='string'||location.length>16384)throw Error('Invalid log download location');
 const u=new URL(location);
 if(u.protocol!=='https:'||u.hostname!==downloadHost||u.port||u.username||u.password||u.hash||u.pathname==='/')throw Error('Invalid log download location');
 return u;
}
export function checkFixtureOriginMetadata(run,job,commit,runId,jobId,attempt){
 pin(commit,40);positive(runId);positive(jobId);positive(attempt);
 if(run.id!==runId||run.head_sha!==commit||run.run_attempt!==attempt||run.workflow_id!==365849484||
 run.repository?.full_name!=='Maurits-pixe/PALACO-BOOK-1'||run.status!=='completed'||run.conclusion!=='success'||
 run.path!=='.github/workflows/ci.yml'||job.id!==jobId||job.run_id!==runId||job.head_sha!==commit||
 job.run_attempt!==attempt||job.name!=='verify'||job.status!=='completed'||job.conclusion!=='success'||
 job.run_url!==ROOT+'/actions/runs/'+runId)throw Error('CI origin metadata mismatch');
 return JSON.stringify([1,commit,runId,jobId,attempt,365849484,'verify','completed','success']);
}
function get(url,spki,token,budget,redirect=false){
 return new Promise((resolve,reject)=>{
  const headers={'User-Agent':'PALACO-BOOK1-evidence-review','Accept':redirect?'application/vnd.github+json':'application/octet-stream','Accept-Encoding':'identity'};
  if(url.hostname===API){headers.Accept='application/vnd.github+json';headers['X-GitHub-Api-Version']='2022-11-28';if(token)headers.Authorization='Bearer '+token;}
  let req;
  const timer=setTimeout(()=>req?.destroy(Error('Origin request deadline')),15000);
  const fail=e=>{clearTimeout(timer);reject(e);};
  req=request(url,{method:'GET',headers,agent:false,rejectUnauthorized:true,checkServerIdentity(host,cert){
   const err=checkServerIdentity(host,cert);if(err)return err;
   try{const actual=sha(new X509Certificate(cert.raw).publicKey.export({type:'spki',format:'der'}));if(actual!==spki)return Error('Origin TLS SPKI mismatch');}catch{return Error('Origin TLS certificate invalid');}
  }},res=>{
   res.on('error',fail);res.on('aborted',()=>fail(Error('Origin response aborted')));
   if(redirect&&res.statusCode===302){
    const location=res.headers.location;clearTimeout(timer);res.destroy();resolve({location});return;
   }
   if(res.statusCode!==200||redirect||!['identity',undefined].includes(res.headers['content-encoding'])){res.destroy();fail(Error('Origin response rejected'));return;}
   const mime=String(res.headers['content-type']||'').split(';')[0].trim();
   if(url.hostname===API?mime!=='application/json':!['text/plain','application/octet-stream'].includes(mime)){res.destroy();fail(Error('Origin content type rejected'));return;}
   const chunks=[];let total=0;
   res.on('data',b=>{total+=b.length;if(total>budget){res.destroy();req.destroy();fail(Error('Origin response byte budget'));}else chunks.push(b);});
   res.on('end',()=>{clearTimeout(timer);if(!res.complete||!total)return fail(Error('Origin incomplete response'));resolve(Buffer.concat(chunks));});
  });
  req.on('error',fail);req.end();
 });
}
export async function retrieveFixtureOrigin(commit,runId,jobId,attempt,logPin,apiSpki,downloadHost,downloadSpki,token=''){
 pin(commit,40);positive(runId);positive(jobId);positive(attempt);pin(logPin);pin(apiSpki);pin(downloadSpki);
 checkLogDownloadLocation('https://'+downloadHost+'/probe',downloadHost);
 if(typeof token!=='string'||token.length>4096||!/^[A-Za-z0-9_.-]*$/.test(token))throw Error('Invalid GitHub credential');
 const runUrl=new URL(ROOT+'/actions/runs/'+runId),jobUrl=new URL(ROOT+'/actions/jobs/'+jobId);
 const json=async u=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(await get(u,apiSpki,token,2*1024*1024)));
 const metadata=async()=>checkFixtureOriginMetadata(await json(runUrl),await json(jobUrl),commit,runId,jobId,attempt);
 const before=await metadata();
 const redirect=await get(new URL(jobUrl.href+'/logs'),apiSpki,token,65536,true);
 const location=checkLogDownloadLocation(redirect.location,downloadHost);
 const bytes=await get(location,downloadSpki,'',32*1024*1024);
 const diagnostic=reviewFixtureDiagnosticLog(bytes,commit,runId,jobId,logPin);
 if(await metadata()!==before)throw Error('CI origin metadata changed');
 const encoded=JSON.stringify([1,commit,runId,jobId,attempt,logPin,diagnostic.digest,apiSpki,downloadHost,downloadSpki,before,'PINNED_TLS_RETRIEVAL','NOT_CERTIFIED','HOLD','DENY','BLOCKED']);
 return Object.freeze({encoded,digest:sha('PALACO-BOOK1-FIXTURE-ORIGIN-V1\0'+encoded),commit,runId,jobId,attempt,logDigest:logPin,fixtureDiagnosticDigest:diagnostic.digest,origin:'PINNED_TLS_RETRIEVAL',signedAttestation:'UNVERIFIED',independentExecution:'UNVERIFIED',certification:'NOT_CERTIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
