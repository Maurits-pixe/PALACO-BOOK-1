// Phase 284: offline GitHub CLI attestation verification adapter.
// Trusted administrator-provisioned binary, runtime and independently pinned inputs required.
import {createHash} from 'node:crypto';
import {openSync,closeSync,readSync,fstatSync,constants,writeFileSync,mkdtempSync,rmSync,lstatSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v,n=64){if(typeof v!=='string'||v.length!==n||!/^[0-9a-f]+$/.test(v))throw Error('Invalid native attestation pin');return v;}
// Phase 301: bounded descriptor-based capture, no final symlink traversal.
export function captureNativeAttestationFile(path,pin,max){
  hex(pin);
  if(!Number.isSafeInteger(max)||max<1||max>128*1024*1024)throw Error('Invalid native attestation limit');
  if(typeof path!=='string'||!isAbsolute(path)||path.length>4096||path.includes('\0'))throw Error('Invalid native attestation path');
  if(process.platform!=='linux'||typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')
    throw Error('Unsupported native verification platform');
  const st=lstatSync(path,{bigint:true});
  if(!st.isFile()||st.size<1n||st.size>BigInt(max))throw Error('Invalid native attestation file');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true}),fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
    if(!before.isFile()||fields.some(k=>before[k]!==st[k]))throw Error('Native attestation file changed');
    const bytes=Buffer.alloc(Number(before.size));let used=0;
    while(used<bytes.length){
      const n=readSync(fd,bytes,used,Math.min(65536,bytes.length-used),null);
      if(!n)throw Error('Native attestation file truncated');used+=n;
    }
    const extra=readSync(fd,Buffer.alloc(1),0,1,null),after=fstatSync(fd,{bigint:true}),named=lstatSync(path,{bigint:true});
    if(extra||fields.some(k=>before[k]!==after[k]||before[k]!==named[k]))throw Error('Native attestation file changed');
    if(sha(bytes)!==pin)throw Error('Native attestation digest mismatch');
    return bytes;
  }finally{closeSync(fd);}
}
export function nativeVerificationArguments(artifact,bundle,root,repository,workflow,commit){
  if(typeof repository!=='string'||repository.length>200||!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository))throw Error('Invalid native repository');
  if(typeof workflow!=='string'||!/^\.github\/workflows\/[A-Za-z0-9_-]+\.ya?ml$/.test(workflow))throw Error('Invalid native workflow');
  hex(commit,40);
  for(const p of [artifact,bundle,root])if(typeof p!=='string'||!isAbsolute(p)||p.length>4096||p.includes('\0'))throw Error('Invalid native attestation path');
  return ['attestation','verify',artifact,'--repo',repository,'--bundle',bundle,'--custom-trusted-root',root,
    '--signer-workflow',repository+'/'+workflow,'--source-digest',commit,'--predicate-type','https://slsa.dev/provenance/v1',
    '--deny-self-hosted-runners','--format','json'];
}
// No claim of run-attempt binding: native SLSA verification alone does not establish that.
export function verifyNativeCIAttestation(binary,binaryPin,artifact,artifactPin,bundle,bundlePin,root,rootPin,repository,workflow,commit){
  if(process.platform!=='linux')throw Error('Unsupported native verification platform');
  const bin=captureNativeAttestationFile(binary,binaryPin,128*1024*1024);
  const a=captureNativeAttestationFile(artifact,artifactPin,16*1024*1024),b=captureNativeAttestationFile(bundle,bundlePin,4*1024*1024),t=captureNativeAttestationFile(root,rootPin,4*1024*1024);
  const dir=mkdtempSync(join(tmpdir(),'palaco-native-attestation-'));
  try{
    const paths=['gh','artifact','bundle.jsonl','trusted_root.jsonl'].map(n=>join(dir,n));
    [bin,a,b,t].forEach((bytes,i)=>writeFileSync(paths[i],bytes,{flag:'wx',mode:i===0?0o700:0o600}));
    const args=nativeVerificationArguments(...paths.slice(1),repository,workflow,commit);
    const run=spawnSync(paths[0],args,{cwd:dir,env:{PATH:'/usr/bin:/bin',HOME:dir,GH_CONFIG_DIR:dir,GH_PROMPT_DISABLED:'1'},
      encoding:'utf8',timeout:30000,maxBuffer:1024*1024,killSignal:'SIGKILL'});
    if(run.error||run.status!==0||run.signal)throw Error('Native attestation verification failed');
    const result=JSON.parse(run.stdout);
    if(!Array.isArray(result)||!result.length||result.length>64)throw Error('Invalid native verifier output');
    return Object.freeze({digest:sha('PALACO-BOOK1-NATIVE-CI-ATTESTATION-V1\0'+JSON.stringify([artifactPin,bundlePin,rootPin,binaryPin,repository,workflow,commit])),
      artifactDigest:artifactPin,bundleDigest:bundlePin,commit,repository,workflow,
      nativeVerification:'TRUSTED_CLI_SUCCESS',repositoryNumericIdentity:'UNVERIFIED',providerAttemptBinding:'UNVERIFIED',
      networkIsolation:'NOT_ENFORCED',externalCustody:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  }finally{rmSync(dir,{recursive:true,force:true});}
}
