// Phase 278: parent-observed worker membership with a start/finish handshake.
// Trusted Linux procfs, cgroup mount, runtime and stable administrator policy required.
import {performance} from 'node:perf_hooks';
import {encodeKernelSample,commitKernelSampleHistory} from './continuous-kernel-resource-evidence.mjs';
import {spawn} from 'node:child_process';
import {readFileSync,realpathSync,statfsSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {checkCgroupPolicy} from './cgroup-memory-process-isolation.mjs';
const worker=new URL('./evidence-snapshot-verification.mjs',import.meta.url).href;
export function checkWorkerMembership(text,group){
  if(typeof group!=='string'||group.length>1024||!/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(group)||
    group.split('/').some(s=>s==='.'||s==='..'))throw Error('Invalid worker cgroup path');
  if(typeof text!=='string'||text.length>4096||text.trim()!=='0::'+group)throw Error('Worker cgroup membership mismatch');
  return true;
}
function observe(pid,group){
  if(process.platform!=='linux')throw Error('Unsupported worker cgroup platform');
  if(!Number.isSafeInteger(pid)||pid<1)throw Error('Invalid worker PID');
  if(statfsSync('/proc',{bigint:true}).type!==0x9fa0n)throw Error('Invalid proc filesystem');
  checkWorkerMembership(readFileSync('/proc/'+pid+'/cgroup','utf8'),group);
  const root=realpathSync('/sys/fs/cgroup'),dir=join(root,group);
  if(realpathSync(dir)!==dir||statfsSync(dir,{bigint:true}).type!==0x63677270n)throw Error('Invalid worker cgroup filesystem');
  const st=lstatSync(dir,{bigint:true}),read=n=>readFileSync(join(dir,n),'utf8').trim();
  if(read('cgroup.type')!=='domain')throw Error('Invalid worker cgroup type');
  const policy=checkCgroupPolicy({memory:read('memory.max'),swap:read('memory.swap.max'),tasks:read('pids.max'),cpu:read('cpu.max')});
  return {group,identity:String(st.dev)+':'+String(st.ino),...policy};
}
const source=`
import {readFileSync} from 'node:fs';
import {createInterface} from 'node:readline';
const [e,i,d,g]=process.argv.slice(1);
const rl=createInterface({input:process.stdin,crlfDelay:Infinity});
const commands=rl[Symbol.asyncIterator]();
function membership(){
  if(readFileSync('/proc/self/cgroup','utf8').trim()!=='0::'+g)throw Error('Worker membership mismatch');
}
membership();
const limits=readFileSync('/proc/self/limits','utf8');
for(const [name,value] of [['Max address space',2147483648],['Max cpu time',8],['Max open files',64],['Max core file size',0]]){
  const fields=limits.split('\\n').find(s=>s.startsWith(name+' '))?.slice(name.length).trim().split(/\\s+/);
  if(!fields||fields[0]!==String(value)||fields[1]!==String(value))throw Error('Worker rlimit mismatch');
}
console.log(JSON.stringify(['READY',process.pid]));
if((await commands.next()).value!=='GO')throw Error('Missing start acknowledgement');
membership();
const {verifyEvidenceSnapshot}=await import(${JSON.stringify(worker)});
const result=verifyEvidenceSnapshot(e,i,d);
membership();
console.log(JSON.stringify(['DONE',result.digest,result.fileCount,result.bytesReadBudget]));
if((await commands.next()).value!=='FINISH')throw Error('Missing final acknowledgement');
rl.close();
process.stdin.destroy();
`;
// Only the fixed verifier is executed. Parent reads the child's actual procfs entry
// at two rendezvous points while the child remains alive. No cgroup writes or OOM tests.
export async function verifyIndependentlyObservedCgroup(evidence,issuance,digest,group){
  for(const p of [evidence,issuance])if(typeof p!=='string'||!p.length||p.length>4096||p.includes('\0'))throw Error('Invalid worker path');
  if(typeof digest!=='string'||!/^[0-9a-f]{64}$/.test(digest))throw Error('Invalid worker digest');
  const initial=observe(process.pid,group);
  return new Promise((resolve,reject)=>{
    const child=spawn('/usr/bin/prlimit',['--as=2147483648:2147483648','--cpu=8:8','--nofile=64:64','--core=0:0','--',
      process.execPath,'--max-old-space-size=128','--jitless','--input-type=module','-e',source,'--',evidence,issuance,digest,group],
      {env:{PATH:'/usr/bin:/bin'},stdio:['pipe','pipe','pipe']});
    let stage=0,buffer='',total=0,report,failed=false;
    const started=performance.now(),samples=[];
    const sampling=setInterval(()=>{
      if(failed||stage!==1)return;
      try{record('SAMPLE');}catch(error){fail(error);}
    },100);
    const timer=setTimeout(()=>fail(Error('Worker deadline exceeded')),10000);
    function fail(error){if(failed)return;failed=true;clearTimeout(timer);clearInterval(sampling);child.kill('SIGKILL');child.stdin.destroy();reject(error);}
    function check(){if(JSON.stringify(observe(child.pid,group))!==JSON.stringify(initial)||
      JSON.stringify(observe(process.pid,group))!==JSON.stringify(initial))throw Error('Worker cgroup policy changed');}
    function record(kind){
      if(samples.length>=128)throw Error('Kernel sample limit exceeded');
      check();
      samples.push(encodeKernelSample(initial,Math.floor(performance.now()-started),kind));
    }
    child.on('error',fail);child.stdin.on('error',fail);
    child.stderr.on('data',chunk=>{total+=chunk.length;if(total>16384)fail(Error('Worker output limit'));});
    child.stdout.on('data',chunk=>{
      if(failed)return;
      total+=chunk.length;if(total>16384){fail(Error('Worker output limit'));return;}
      buffer+=chunk.toString('utf8');
      try{
        let at;
        while((at=buffer.indexOf('\n'))!==-1){
          const line=buffer.slice(0,at);buffer=buffer.slice(at+1);
          const v=JSON.parse(line);
          if(stage===0&&Array.isArray(v)&&v.length===2&&v[0]==='READY'&&v[1]===child.pid){
            record('READY');stage=1;child.stdin.write('GO\n');
          }else if(stage===1&&Array.isArray(v)&&v.length===4&&v[0]==='DONE'&&v[1]===digest&&
            Number.isSafeInteger(v[2])&&v[2]>=0&&v[2]<=30000&&Number.isSafeInteger(v[3])&&v[3]>=0&&v[3]<=67108864){
            record('DONE');stage=2;report={digest:v[1],fileCount:v[2],bytesReadBudget:v[3]};child.stdin.end('FINISH\n');
          }else throw Error('Invalid worker handshake');
        }
      }catch(error){fail(error);}
    });
    child.on('close',(code,signal)=>{
      if(failed)return;
      clearTimeout(timer);clearInterval(sampling);
      if(code!==0||signal||stage!==2||buffer!==''){fail(Error('Incomplete worker verification'));return;}
      let kernelHistory;
      try{kernelHistory=commitKernelSampleHistory(digest,samples);}catch(error){fail(error);return;}
      resolve(Object.freeze({...report,kernelHistory,cgroup:Object.freeze(initial),workerMembership:'PARENT_OBSERVED_AT_TWO_RENDEZVOUS',
        resourcePolicy:'KERNEL_CONFIGURED_LIMITS_OBSERVED',continuousMembership:'UNVERIFIED',oomEnforcement:'NOT_TESTED',
        sandbox:'NOT_ESTABLISHED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'}));
    });
  });
}
