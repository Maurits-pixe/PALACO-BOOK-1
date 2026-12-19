// Phase 268: verify an externally provisioned cgroup v2 before snapshot replay.
// No privilege escalation, migration, or modification of kernel settings.
import {readFileSync,realpathSync,statfsSync} from 'node:fs';
import {join} from 'node:path';
import {types} from 'node:util';
import {verifySnapshotWithKernelLimits} from './os-enforced-resource-isolation.mjs';
const LIMITS=Object.freeze({memoryBytes:536870912,swapBytes:0,tasks:64,cpuQuota:100000,cpuPeriod:100000});
function own(o,k){
  if(!o||typeof o!=='object'||types.isProxy(o))throw Error('Invalid cgroup policy input');
  const d=Object.getOwnPropertyDescriptor(o,k);
  if(!d||!Object.hasOwn(d,'value'))throw Error('Missing cgroup policy field');
  return d.value;
}
function integer(v){
  if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,15})$/.test(v))throw Error('Invalid or unlimited cgroup resource');
  const n=Number(v);if(!Number.isSafeInteger(n))throw Error('Invalid cgroup integer');return n;
}
// Pure policy check is not evidence that the kernel actually applied these values.
export function checkCgroupPolicy(input){
  const memory=integer(own(input,'memory')),swap=integer(own(input,'swap')),tasks=integer(own(input,'tasks'));
  const cpu=own(input,'cpu');
  if(typeof cpu!=='string'||!/^\d{1,15} \d{1,15}$/.test(cpu))throw Error('Invalid or unlimited cgroup CPU');
  const [quota,period]=cpu.split(' ').map(integer);
  if(memory<1||memory>LIMITS.memoryBytes||swap!==0||tasks<1||tasks>LIMITS.tasks||
    period!==LIMITS.cpuPeriod||quota<1||quota>LIMITS.cpuQuota)throw Error('Cgroup resource policy exceeded');
  return Object.freeze({memory,swap,tasks,quota,period});
}
function observe(expectedGroup){
  if(process.platform!=='linux')throw Error('Unsupported cgroup platform');
  if(typeof expectedGroup!=='string'||expectedGroup.length>1024||
    !/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(expectedGroup)||
    expectedGroup.split('/').some(v=>v==='.'||v==='..'))throw Error('Invalid dedicated cgroup path');
  const membership=readFileSync('/proc/self/cgroup','utf8').trim().split('\n');
  if(membership.length!==1||membership[0]!=='0::'+expectedGroup)throw Error('Cgroup membership mismatch');
  const root=realpathSync('/sys/fs/cgroup'),dir=join(root,expectedGroup);
  if(realpathSync(dir)!==dir||statfsSync(dir,{bigint:true}).type!==0x63677270n)throw Error('Invalid cgroup v2 filesystem');
  const read=name=>readFileSync(join(dir,name),'utf8').trim();
  if(read('cgroup.type')!=='domain')throw Error('Unsupported cgroup type');
  const policy=checkCgroupPolicy({memory:read('memory.max'),swap:read('memory.swap.max'),tasks:read('pids.max'),cpu:read('cpu.max')});
  return Object.freeze({group:expectedGroup,...policy});
}
// Caller must arrange trusted, non-writable cgroup controls and stable membership.
// Children inherit membership; this is not a namespace or filesystem sandbox.
export function verifySnapshotWithCgroupLimits(evidence,issuance,digest,expectedGroup){
  const before=observe(expectedGroup);
  const snapshot=verifySnapshotWithKernelLimits(evidence,issuance,digest);
  const after=observe(expectedGroup);
  if(JSON.stringify(before)!==JSON.stringify(after))throw Error('Cgroup policy changed');
  return Object.freeze({...snapshot,cgroup:after,cgroupPolicy:'OBSERVED_BEFORE_AND_AFTER',
    aggregateMemoryLimit:'CGROUP_MEMORY_MAX_CONFIGURED',workerMembership:'INHERITED_NOT_INDEPENDENTLY_OBSERVED',
    oomEnforcement:'NOT_TESTED',sandbox:'NOT_ESTABLISHED',platformCertification:'NOT_CERTIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
