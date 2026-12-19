// Phase 287: shared per-root writer protocol for selected durable evidence publishers.
// Trusted stable directory and cooperative processes required. No automatic crash unlock.
import {randomBytes} from 'node:crypto';
import {realpathSync,lstatSync,openSync,closeSync,writeFileSync,readSync,fsyncSync,fstatSync,unlinkSync,constants} from 'node:fs';
import {join} from 'node:path';
const LOCK='.palaco-shared-writer-v1';
function identity(s){return String(s.dev)+':'+String(s.ino);}
function sync(root){
  const fd=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
  try{fsyncSync(fd);}finally{closeSync(fd);}
}
export function withSharedEvidenceWriter(directory,kind,operation,preflight=()=>{}){
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_DIRECTORY!=='number')throw Error('Unsupported shared writer platform');
  if(typeof directory!=='string'||!directory.length||directory.length>4096||directory.includes('\0'))throw Error('Invalid shared writer directory');
  if(!['NONCE_ISSUANCE','FRESHNESS_CONSUMPTION','MONITOR_CHECKPOINT','SPLIT_VIEW_INCIDENT','STORAGE_TRANSACTION'].includes(kind)||
    typeof operation!=='function'||typeof preflight!=='function')throw Error('Invalid shared writer operation');
  const root=realpathSync(directory),before=lstatSync(root,{bigint:true});
  if(!before.isDirectory())throw Error('Invalid shared writer root');
  const path=join(root,LOCK),body=Buffer.from(JSON.stringify([1,kind,randomBytes(32).toString('hex'),identity(before)]));
  const fd=openSync(path,constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  function check(){
    const a=fstatSync(fd,{bigint:true}),b=lstatSync(path,{bigint:true}),r=lstatSync(root,{bigint:true});
    if(!a.isFile()||!b.isFile()||identity(a)!==identity(b)||a.nlink!==1n||
      a.size!==BigInt(body.length)||b.size!==a.size||!r.isDirectory()||identity(r)!==identity(before))
      throw Error('Shared writer identity changed');
    const buf=Buffer.alloc(body.length+1),n=readSync(fd,buf,0,buf.length,0);
    if(n!==body.length||!buf.subarray(0,n).equals(body))throw Error('Shared writer lock changed');
  }
  try{
    writeFileSync(fd,body);fsyncSync(fd);sync(root);check();
    // The trusted preflight must perform reads only. A refusal here has not
    // begun evidence mutation, so a checked lock release is safe.
    try{
      if(preflight(root)!==undefined)throw Error('Shared writer preflight must be synchronous');
    }catch(error){check();unlinkSync(path);sync(root);throw error;}
    const result=operation(root);
    if(result&&typeof result.then==='function')throw Error('Shared writer must be synchronous');
    check();unlinkSync(path);sync(root);
    return result;
  }finally{closeSync(fd);}
}
// Explicit read-only inspection; existence is not authority to delete a lock.
export function assertSharedWriterIdle(directory){
  const root=realpathSync(directory);
  try{lstatSync(join(root,LOCK));}catch(e){if(e.code==='ENOENT')return true;throw e;}
  throw Error('Shared evidence writer busy or interrupted');
}

// Read-only destination preflight under the shared lock. Never remove an existing receipt.
export function assertPublicationAbsent(root,name){
  if(typeof name!=='string'||!/^(?:[0-9a-f]{64}\.(?:freshness-spent|nonce-issuance|split-view)|[1-9][0-9]?\.monitor-checkpoint)$/.test(name))
    throw Error('Invalid shared publication name');
  try{lstatSync(join(root,name));}catch(e){if(e.code==='ENOENT')return;throw e;}
  const error=Error('EEXIST: evidence publication already exists');error.code='EEXIST';throw error;
}
