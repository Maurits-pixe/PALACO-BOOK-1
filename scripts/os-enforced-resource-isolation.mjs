// Phase 258: Linux kernel rlimits for the trusted snapshot worker, not a sandbox.
import { spawnSync } from 'node:child_process';
const worker=new URL('./evidence-snapshot-verification.mjs',import.meta.url).href;
const limits=Object.freeze({addressSpace:2147483648,cpuSeconds:8,openFiles:64,coreBytes:0,wallMs:10000});
const source=`
import {readFileSync} from 'node:fs';
const expected=[['Max address space',2147483648],['Max cpu time',8],['Max open files',64],['Max core file size',0]];
const text=readFileSync('/proc/self/limits','utf8');
for(const [name,value] of expected){
  const line=text.split('\\n').find(s=>s.startsWith(name+' '));
  const fields=line?.slice(name.length).trim().split(/\\s+/);
  if(!fields||fields[0]!==String(value)||fields[1]!==String(value))throw new Error('Kernel limit mismatch');
}
const {verifyEvidenceSnapshot}=await import(${JSON.stringify(worker)});
const [evidence,issuance,digest]=process.argv.slice(1);
const result=verifyEvidenceSnapshot(evidence,issuance,digest);
process.stdout.write(JSON.stringify({digest:result.digest,fileCount:result.fileCount,bytesReadBudget:result.bytesReadBudget,limitsVerified:true}));
`;
// Trust the installed system launcher, kernel, Node binary and repository source.
// RLIMIT_AS bounds virtual address space, not RSS; no network or filesystem sandbox.
export function verifySnapshotWithKernelLimits(evidence,issuance,digest){
  if(process.platform!=='linux')throw new Error('Unsupported kernel resource platform');
  for(const p of [evidence,issuance])
    if(typeof p!=='string'||!p.length||p.length>4096||p.includes('\0'))throw new Error('Invalid kernel worker path');
  if(typeof digest!=='string'||!/^[0-9a-f]{64}$/.test(digest))throw new Error('Invalid kernel worker anchor');
  const run=spawnSync('/usr/bin/prlimit',['--as=2147483648:2147483648','--cpu=8:8','--nofile=64:64','--core=0:0','--',
    process.execPath,'--max-old-space-size=128','--jitless','--input-type=module','-e',source,'--',evidence,issuance,digest],
    {encoding:'utf8',timeout:limits.wallMs,killSignal:'SIGKILL',maxBuffer:16384,env:{PATH:'/usr/bin:/bin'}});
  if(run.error||run.status!==0||run.signal)throw new Error('Kernel limited worker failed');
  const result=JSON.parse(run.stdout);
  if(result.digest!==digest||result.limitsVerified!==true||!Number.isSafeInteger(result.fileCount)||result.fileCount<0||result.fileCount>30000||
    !Number.isSafeInteger(result.bytesReadBudget)||result.bytesReadBudget<0||result.bytesReadBudget>67108864)
    throw new Error('Invalid kernel limited report');
  return Object.freeze({...result,limits,resourcePolicy:'LINUX_RLIMITS_CONFIRMED_BY_WORKER',
    rssHardLimit:'NOT_ESTABLISHED',sandbox:'NOT_ESTABLISHED',platformCertification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
