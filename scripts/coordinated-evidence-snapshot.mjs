// Phase 277: cooperative exclusive writer/snapshot coordination.
// Trusted stable roots and universal participation are prerequisites.
// A crash or failed transaction leaves a durable lock; no automatic removal.
import {createHash,randomBytes} from 'node:crypto';
import {realpathSync,lstatSync,openSync,closeSync,writeFileSync,readSync,fsyncSync,fstatSync,unlinkSync,constants} from 'node:fs';
import {join,relative,isAbsolute} from 'node:path';
import {verifyEvidenceSnapshot,observeEvidenceSnapshot} from './evidence-snapshot-verification.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const name='.palaco-evidence-transaction-v1';
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid coordination digest');return v;}
function root(v){
  if(typeof v!=='string'||!v.length||v.length>4096||v.includes('\0'))throw Error('Invalid coordination root');
  const p=realpathSync(v),s=lstatSync(p,{bigint:true});
  if(!s.isDirectory())throw Error('Invalid coordination directory');
  return {path:p,id:String(s.dev)+':'+String(s.ino)};
}
function overlap(a,b){
  const r=relative(a.path,b.path);
  return a.id===b.id||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('../')&&!r.startsWith('..\\'));
}
function roots(coordinator,evidence,issuance){
  const all=[root(coordinator),root(evidence),root(issuance)];
  for(let i=0;i<all.length;i++)for(let j=i+1;j<all.length;j++)
    if(overlap(all[i],all[j])||overlap(all[j],all[i]))throw Error('Coordination roots must be separate');
  return all;
}
function syncDirectory(path){
  const fd=openSync(path,constants.O_RDONLY|constants.O_DIRECTORY);
  try{fsyncSync(fd);}finally{closeSync(fd);}
}
function checkIdentity(fd,path,body){
  const a=fstatSync(fd,{bigint:true}),b=lstatSync(path,{bigint:true});
  if(!a.isFile()||!b.isFile()||a.dev!==b.dev||a.ino!==b.ino||a.nlink!==1n||
    a.size!==BigInt(body.length)||b.size!==a.size)throw Error('Coordination lock identity changed');
  const data=Buffer.alloc(body.length+1),n=readSync(fd,data,0,data.length,0);
  if(n!==body.length||!data.subarray(0,n).equals(body))throw Error('Coordination lock content changed');
}
function withLock(coordinator,evidence,issuance,expected,mode,operation){
  if(process.platform!=='linux'||typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_DIRECTORY!=='number')
    throw Error('Unsupported coordination platform');
  hex(expected);
  const all=roots(coordinator,evidence,issuance),[c,e,i]=all;
  const path=join(c.path,name),nonce=randomBytes(32).toString('hex');
  const body=Buffer.from(JSON.stringify([1,mode,nonce,expected,e.id,i.id]));
  const fd=openSync(path,constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{
    writeFileSync(fd,body);fsyncSync(fd);syncDirectory(c.path);
    checkIdentity(fd,path,body);
    const before=verifyEvidenceSnapshot(e.path,i.path,expected);
    const output=operation(e.path,i.path,before);
    // Never release on error, rejected promise, or observed identity drift.
    checkIdentity(fd,path,body);
    const afterRoots=roots(c.path,e.path,i.path);
    if(afterRoots.some((v,j)=>v.id!==all[j].id||v.path!==all[j].path))throw Error('Coordination root identity changed');
    unlinkSync(path);syncDirectory(c.path);
    return output;
  }finally{closeSync(fd);}
}
export function verifyCoordinatedSnapshot(coordinator,evidence,issuance,expected){
  return withLock(coordinator,evidence,issuance,expected,'READ',(e,i,before)=>{
    const after=verifyEvidenceSnapshot(e,i,expected);
    if(before.encoded!==after.encoded)throw Error('Coordinated snapshot changed');
    return Object.freeze({...after,coordination:'COOPERATIVE_EXCLUSIVE_LOCK',atomicity:'COOPERATIVE_ONLY',
      writerQuiescence:'CONDITIONAL_ON_PARTICIPATION',externalCustody:'UNVERIFIED',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  });
}
// Trusted synchronous writer only. Exact pre-state and post-state pins are mandatory.
// This is coordination, not rollback or an atomic multi-file write transaction.
export function coordinateEvidenceWrite(coordinator,evidence,issuance,expectedBefore,expectedAfter,writer){
  hex(expectedAfter);
  if(typeof writer!=='function')throw Error('Invalid coordinated writer');
  return withLock(coordinator,evidence,issuance,expectedBefore,'WRITE',(e,i)=>{
    const status=writer(e,i);
    if(status!==undefined)throw Error('Coordinated writer must return undefined synchronously');
    const after=observeEvidenceSnapshot(e,i);
    if(after.digest!==expectedAfter)throw Error('Coordinated post-state mismatch');
    return Object.freeze({before:expectedBefore,after:after.digest,
      digest:sha('PALACO-BOOK1-COORDINATED-WRITE-V1\0'+JSON.stringify([expectedBefore,after.digest])),
      coordination:'COOPERATIVE_EXCLUSIVE_LOCK',atomicity:'UNVERIFIED',rollback:'NOT_PERFORMED',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  });
}
