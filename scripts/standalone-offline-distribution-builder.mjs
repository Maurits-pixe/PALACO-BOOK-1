// Phase 302: deterministic source-only package builder, no signing or installation.
// Trusted local Git object database and private, administrator-controlled output parent required.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,mkdirSync,mkdtempSync,writeFileSync,openSync,closeSync,fsyncSync,constants} from 'node:fs';
import {join,dirname,isAbsolute} from 'node:path';
import {collectDistributionSource} from './distribution-source-equivalence.mjs';
import {encodeDistributionManifest} from './offline-distribution-integrity.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid builder pin');return v;}
function syncDir(path){
  const fd=openSync(path,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
  try{fsyncSync(fd);}finally{closeSync(fd);}
}
function durable(path,bytes){
  const fd=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
}
export function buildOfflineSourceDistribution(gitRoot,commit,sourcePin,outputParent,version,platform,previous,signer){
  if(process.platform!=='linux'||typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_DIRECTORY!=='number')
    throw Error('Unsupported builder platform');
  hex(sourcePin);hex(previous);hex(signer);
  const source=collectDistributionSource(gitRoot,commit);
  if(source.digest!==sourcePin)throw Error('Builder source pin mismatch');
  const manifest=encodeDistributionManifest(version,platform,previous,signer,source.rows.map(r=>r.slice(0,3)));
  if(typeof outputParent!=='string'||!isAbsolute(outputParent)||outputParent.length>4096||outputParent.includes('\0'))
    throw Error('Invalid builder output parent');
  const parent=realpathSync(outputParent),st=lstatSync(parent,{bigint:true});
  if(!st.isDirectory())throw Error('Invalid builder output parent');
  const repo=realpathSync(gitRoot);
  if(parent===repo||parent.startsWith(repo+'/'))throw Error('Builder output inside source repository');
  // Capture all bytes before creating any output. Git object IDs are independently checked.
  const captured=[];
  for(const [path,size,digest,oid] of source.rows){
    const run=spawnSync('/usr/bin/git',['-C',repo,'cat-file','blob',oid],{
      env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',
        GIT_NO_REPLACE_OBJECTS:'1',GIT_TERMINAL_PROMPT:'0',GIT_NO_LAZY_FETCH:'1'},
      timeout:5000,maxBuffer:16*1024*1024,killSignal:'SIGKILL'});
    if(run.error||run.status!==0||run.signal||run.stdout.length!==size||sha(run.stdout)!==digest||
      createHash('sha1').update('blob '+size+'\0').update(run.stdout).digest('hex')!==oid)
      throw Error('Builder source blob mismatch');
    captured.push([path,run.stdout]);
  }
  if(collectDistributionSource(repo,commit).digest!==sourcePin)throw Error('Builder source changed');
  // Private unique staging directory; never replace any existing package.
  const stage=mkdtempSync(join(parent,'palaco-source-draft-')),payload=join(stage,'payload');
  mkdirSync(payload,{mode:0o700});
  const dirs=new Set([payload]);
  for(const [path,bytes] of captured){
    const target=join(payload,path),dir=dirname(target);
    mkdirSync(dir,{recursive:true,mode:0o700});
    for(let d=dir;d!==payload;d=dirname(d))dirs.add(d);
    durable(target,bytes);
  }
  for(const d of [...dirs].sort((a,b)=>b.length-a.length))syncDir(d);
  durable(join(stage,'manifest.txt'),manifest);
  durable(join(stage,'source-inventory.json'),source.encoded);
  const manifestDigest=sha(manifest);
  const marker=JSON.stringify([1,commit,sourcePin,manifestDigest,source.rows.length,'UNSIGNED_DRAFT']);
  durable(join(stage,'build-completion.json'),marker);
  syncDir(stage);syncDir(parent);
  const end=lstatSync(parent,{bigint:true});
  if(end.dev!==st.dev||end.ino!==st.ino)throw Error('Builder output parent changed');
  return Object.freeze({directory:stage,payload,manifest,manifestDigest,sourceDigest:sourcePin,commit,fileCount:source.rows.length,
    digest:sha('PALACO-BOOK1-SOURCE-BUILD-V1\0'+marker),state:'UNSIGNED_DRAFT',
    dependencyClosure:'UNVERIFIED',reproducibleArchive:'NOT_PERFORMED',installation:'NOT_PERFORMED',
    publication:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
