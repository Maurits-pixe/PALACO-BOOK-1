// Phase 317: read-only observation of a pre-provisioned Linux runtime boundary.
// No process creation, migration, namespace changes or application activation.
// Trusted procfs, kernel, administrator, and stable target process are prerequisites.
import {createHash} from 'node:crypto';
import {readFileSync,readlinkSync,statfsSync,realpathSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {types} from 'node:util';
import {checkCgroupPolicy} from './cgroup-memory-process-isolation.mjs';
import {checkWorkerMembership} from './independent-cgroup-enforcement.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('Invalid runtime boundary pin');return v;}
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid runtime boundary input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing runtime boundary field');return d.value;
}
function namespace(v){
  if(typeof v!=='string'||!/^net:\[[1-9][0-9]{0,19}\]$/.test(v))throw Error('Invalid network namespace identity');
  return v;
}
// Pure policy helper. Detached strings alone are not kernel evidence.
export function checkRuntimeBoundaryPolicy(input){
  const status=own(input,'status'),network=namespace(own(input,'network')),observer=namespace(own(input,'observerNetwork'));
  if(typeof status!=='string'||status.length>65536)throw Error('Invalid process status');
  const fields=new Map();
  for(const line of status.split('\n')){
    const i=line.indexOf(':');if(i<1)continue;
    const k=line.slice(0,i);
    if(fields.has(k))throw Error('Duplicate process status field');
    fields.set(k,line.slice(i+1).trim());
  }
  if(fields.get('NoNewPrivs')!=='1'||fields.get('Seccomp')!=='2')throw Error('Runtime privilege or seccomp policy mismatch');
  for(const k of ['CapInh','CapPrm','CapEff','CapBnd','CapAmb'])
    if(!/^0{16}$/.test(fields.get(k)??''))throw Error('Runtime capability policy mismatch');
  const uid=fields.get('Uid')?.split(/\s+/),gid=fields.get('Gid')?.split(/\s+/);
  for(const ids of [uid,gid])if(!ids||ids.length!==4||ids.some(v=>! /^[1-9][0-9]{0,9}$/.test(v)||v!==ids[0]))
    throw Error('Runtime credential policy mismatch');
  if(network===observer)throw Error('Runtime network namespace is not distinct');
  return Object.freeze({uid:uid[0],gid:gid[0],network,observerNetwork:observer,
    noNewPrivileges:true,seccompMode:2,capabilities:'ZERO_ALL_FIVE_SETS'});
}
function startIdentity(pid){
  const raw=readFileSync('/proc/'+pid+'/stat','utf8');
  if(raw.length>65536||!raw.startsWith(pid+' ('))throw Error('Invalid process stat');
  const end=raw.lastIndexOf(') '),fields=raw.slice(end+2).trim().split(/\s+/);
  if(end<0||fields.length<20||['Z','X','x'].includes(fields[0])||!/^[0-9]+$/.test(fields[19]))
    throw Error('Invalid process start identity');
  return fields[19];
}
function observe(pid,group){
  if(statfsSync('/proc',{bigint:true}).type!==0x9fa0n)throw Error('Invalid proc filesystem');
  const proc='/proc/'+pid,start=startIdentity(pid);
  const identity=checkRuntimeBoundaryPolicy({status:readFileSync(proc+'/status','utf8'),
    network:readlinkSync(proc+'/ns/net'),observerNetwork:readlinkSync('/proc/self/ns/net')});
  checkWorkerMembership(readFileSync(proc+'/cgroup','utf8'),group);
  const root=realpathSync('/sys/fs/cgroup'),dir=join(root,group);
  if(realpathSync(dir)!==dir||statfsSync(dir,{bigint:true}).type!==0x63677270n)throw Error('Invalid runtime cgroup filesystem');
  const st=lstatSync(dir,{bigint:true}),read=name=>readFileSync(join(dir,name),'utf8').trim();
  if(read('cgroup.type')!=='domain')throw Error('Invalid runtime cgroup type');
  const limits=checkCgroupPolicy({memory:read('memory.max'),swap:read('memory.swap.max'),tasks:read('pids.max'),cpu:read('cpu.max')});
  if(startIdentity(pid)!==start)throw Error('Runtime process identity changed');
  return {pid,start,group,cgroupIdentity:String(st.dev)+':'+String(st.ino),...limits,...identity};
}
// buildReportPin is a contextual external commitment, not proof of the loaded image.
export function inspectLocalRuntimeBoundary(pid,group,buildReportPin){
  hex(buildReportPin);
  if(process.platform!=='linux'||!Number.isSafeInteger(pid)||pid<1||pid>2147483647||pid===process.pid)
    throw Error('Invalid runtime inspection target');
  if(typeof group!=='string'||group.length>1024||!/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(group)||
    group.split('/').some(s=>s==='.'||s==='..'))throw Error('Invalid runtime cgroup path');
  const a=observe(pid,group),b=observe(pid,group);
  if(JSON.stringify(a)!==JSON.stringify(b))throw Error('Runtime boundary changed');
  const encoded=JSON.stringify([1,buildReportPin,a,'OBSERVATION_ONLY','HOLD','DENY','BLOCKED']);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-LOCAL-RUNTIME-BOUNDARY-V1\0'+encoded),
    buildReportDigest:buildReportPin,observation:Object.freeze(a),
    resourcePolicy:'KERNEL_CONFIGURED_LIMITS_OBSERVED',networkNamespace:'DISTINCT_AT_TWO_OBSERVATIONS',
    networkReachability:'UNVERIFIED',seccompFilterContents:'UNVERIFIED',filesystemIsolation:'UNVERIFIED',
    continuousEnforcement:'UNVERIFIED',loadedBuildIdentity:'UNVERIFIED',applicationExecution:'NOT_PERFORMED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function verifyLocalRuntimeBoundary(pid,group,buildReportPin,expectedPin){
  hex(expectedPin);const report=inspectLocalRuntimeBoundary(pid,group,buildReportPin);
  if(report.digest!==expectedPin)throw Error('Runtime boundary commitment mismatch');return report;
}
