// Phase 259: local filesystem capability probe, not physical durability certification.
import { createHash,randomBytes } from 'node:crypto';
import { realpathSync,mkdtempSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,unlinkSync,rmSync,constants,fstatSync,readSync,statfsSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
const sha=v=>createHash('sha256').update(v).digest('hex');
const child=`
import {openSync,closeSync,readSync,fstatSync,constants} from 'node:fs';
import {createHash} from 'node:crypto';
const [path,digest]=process.argv.slice(1);
const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
try{
  const before=fstatSync(fd,{bigint:true});
  if(!before.isFile()||before.size!==64n)throw Error('Invalid probe file');
  const buf=Buffer.alloc(65);let n=0;
  while(n<buf.length){const k=readSync(fd,buf,n,buf.length-n,null);if(!k)break;n+=k;}
  const after=fstatSync(fd,{bigint:true});
  if(n!==64||before.size!==after.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs||
    createHash('sha256').update(buf.subarray(0,n)).digest('hex')!==digest)throw Error('Probe read mismatch');
  process.stdout.write('PASS');
}finally{closeSync(fd);}
`;
// Caller supplies a trusted writable root on the filesystem being evaluated.
// No existing files are modified. Only the private synthetic probe is cleaned up.
export function probeStorageDurability(directory){
  if(!['linux','darwin'].includes(process.platform)||typeof constants.O_NOFOLLOW!=='number'||
    typeof constants.O_NONBLOCK!=='number'||typeof constants.O_DIRECTORY!=='number')
    throw new Error('Unsupported durability platform');
  if(typeof directory!=='string'||!directory.length||directory.length>4096||directory.includes('\0'))
    throw new Error('Invalid durability probe root');
  const root=realpathSync(directory),stage=mkdtempSync(join(root,'.palaco-durability-'));
  const temp=join(stage,'source'),target=join(stage,'published');
  try{
    const body=randomBytes(64),digest=sha(body);
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,target);
    let rejected=false;
    try{linkSync(temp,target);}catch(error){if(error.code!=='EEXIST')throw error;rejected=true;}
    if(!rejected)throw new Error('Exclusive publication not enforced');
    unlinkSync(temp);
    const dir=openSync(stage,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    const run=spawnSync(process.execPath,['--input-type=module','-e',child,'--',target,digest],
      {encoding:'utf8',timeout:5000,killSignal:'SIGKILL',maxBuffer:4096,env:{PATH:process.env.PATH??''}});
    if(run.error||run.status!==0||run.signal||run.stdout!=='PASS')throw new Error('Durability independent read failed');
    const fs=statfsSync(stage,{bigint:true});
    return Object.freeze({platform:process.platform,arch:process.arch,node:process.version,filesystemType:String(fs.type),
      exclusivePublication:'OBSERVED',fileSync:'SUCCEEDED',directorySync:'SUCCEEDED',independentRead:'OBSERVED_MATCH',
      duplicatePublication:'REJECTED',powerLossDurability:'UNVERIFIED',crossPlatformCertification:'NOT_CERTIFIED',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  }finally{rmSync(stage,{recursive:true,force:true});}
}
