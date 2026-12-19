// Phase 262: read-only GitHub metadata authentication against signed provenance.
import { request } from 'node:https';
import { checkServerIdentity } from 'node:tls';
import { X509Certificate,createHash } from 'node:crypto';
import { types } from 'node:util';
import { verifyCIArtifactProvenance } from './ci-artifact-provenance.mjs';
const HOST='api.github.com',MAX=1024*1024;
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid provider object');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing provider field');
  return d.value;
}
function equal(actual,expected){if(actual!==expected)throw Error('Provider metadata mismatch');}
// Validate exact attempt response and artifact metadata, not a detached success flag.
export function checkCIProviderMetadata(run,artifact,pins){
  for(const [a,b] of [['id','runId'],['workflow_id','workflowId'],['run_attempt','attempt'],['head_sha','commit']])
    equal(own(run,a),own(pins,b));
  equal(own(run,'status'),'completed');equal(own(run,'conclusion'),'success');
  const repo=own(run,'repository');
  equal(own(repo,'id'),own(pins,'repositoryId'));equal(own(repo,'full_name'),own(pins,'repository'));
  equal(own(artifact,'id'),own(pins,'artifactId'));equal(own(artifact,'expired'),false);
  equal(own(artifact,'size_in_bytes'),own(pins,'size'));
  equal(own(artifact,'digest'),'sha256:'+own(pins,'artifactDigest'));
  const ar=own(artifact,'workflow_run');
  equal(own(ar,'id'),own(pins,'runId'));equal(own(ar,'repository_id'),own(pins,'repositoryId'));
  equal(own(ar,'head_sha'),own(pins,'commit'));
  return true;
}
function get(path,token,spkiPin){
  return new Promise((resolve,reject)=>{
    let req;
    const timer=setTimeout(()=>req?.destroy(Error('Provider deadline exceeded')),10000);
    const fail=e=>{clearTimeout(timer);reject(e);};
    req=request({hostname:HOST,port:443,path,method:'GET',agent:false,minVersion:'TLSv1.2',rejectUnauthorized:true,
      checkServerIdentity(host,cert){
        const err=checkServerIdentity(host,cert);if(err)return err;
        try{
          const key=new X509Certificate(cert.raw).publicKey.export({format:'der',type:'spki'});
          if(createHash('sha256').update(key).digest('hex')!==spkiPin)return Error('Provider TLS pin mismatch');
        }catch{return Error('Provider TLS certificate invalid');}
      },
      headers:{'User-Agent':'PALACO-BOOK-1','Accept':'application/vnd.github+json',
        'X-GitHub-Api-Version':'2022-11-28','Accept-Encoding':'identity',...(token?{Authorization:'Bearer '+token}:{})}},res=>{
      if(res.statusCode!==200||!/^application\/(?:json|vnd\.github\+json)(?:\s*;|$)/i.test(res.headers['content-type']??'')||
        (res.headers['content-encoding']&&res.headers['content-encoding']!=='identity')){
        res.destroy();req.destroy();fail(Error('Provider response rejected'));return;
      }
      const chunks=[];let total=0;
      res.on('data',chunk=>{total+=chunk.length;if(total>MAX){req.destroy(Error('Provider response size limit'));return;}chunks.push(chunk);});
      res.on('error',fail);res.on('aborted',()=>fail(Error('Provider response aborted')));
      res.on('end',()=>{clearTimeout(timer);try{resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));}catch{reject(Error('Invalid provider JSON'));}});
    });
    req.on('error',fail);req.end();
  });
}
// Caller supplies independently obtained TLS SPKI pin; never learn trust from response.
// No redirect, download, write API, retry, or token logging.
export async function verifyLiveCIProvider(encoded,signature,keyHex,expected,artifactPath,spkiPin,token=''){
  if(typeof spkiPin!=='string'||!/^[0-9a-f]{64}$/.test(spkiPin))throw Error('Invalid provider TLS pin');
  if(typeof token!=='string'||token.length>4096||!/^[A-Za-z0-9_.-]*$/.test(token))throw Error('Invalid provider credential');
  const pins=verifyCIArtifactProvenance(encoded,signature,keyHex,expected,artifactPath);
  const repo=pins.repository.split('/').map(encodeURIComponent).join('/');
  const root='/repos/'+repo+'/actions/';
  const run=await get(root+'runs/'+pins.runId+'/attempts/'+pins.attempt,token,spkiPin);
  const artifact=await get(root+'artifacts/'+pins.artifactId,token,spkiPin);
  checkCIProviderMetadata(run,artifact,pins);
  // Artifact metadata identifies the run, but does not independently bind its attempt.
  return Object.freeze({...pins,liveProviderVerification:'MATCHED_PINNED_HTTPS_METADATA',
    artifactAttemptBinding:'ATTESTED_NOT_PROVIDER_CONFIRMED',globalFreshness:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
