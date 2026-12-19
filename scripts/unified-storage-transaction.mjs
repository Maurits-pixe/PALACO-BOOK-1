// Phase 297: durable intent/completion journal under the shared writer lock.
// Cooperative local storage only. No automatic rollback or recovery.
import {createHash} from 'node:crypto';
import {openSync,closeSync,writeFileSync,fsyncSync,readSync,fstatSync,constants} from 'node:fs';
import {join} from 'node:path';
import {withSharedEvidenceWriter} from './shared-evidence-writer-protocol.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const DOMAIN='PALACO-BOOK1-STORAGE-TRANSACTION-V1\n';
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid transaction digest');return v;}
export function encodeStorageIntent(id,before,after,context){
  return DOMAIN+JSON.stringify([1,'INTENT',hex(id),hex(before),hex(after),hex(context)]);
}
function completion(intent,after){
  return DOMAIN+JSON.stringify([1,'COMPLETION',sha(intent),hex(after)]);
}
function durable(root,name,body){
  const fd=openSync(join(root,name),constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}
  const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
  try{fsyncSync(dir);}finally{closeSync(dir);}
}
function read(root,name){
  const fd=openSync(join(root,name),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true});
    if(!a.isFile()||a.size<1n||a.size>2048n)throw Error('Invalid transaction journal file');
    const buf=Buffer.alloc(Number(a.size)+1);let n=0;
    while(n<buf.length){const got=readSync(fd,buf,n,buf.length-n,null);if(!got)break;n+=got;}
    const b=fstatSync(fd,{bigint:true});
    if(BigInt(n)!==a.size||a.size!==b.size||a.mtimeNs!==b.mtimeNs||a.ctimeNs!==b.ctimeNs)throw Error('Transaction journal changed');
    return buf.subarray(0,n).toString('utf8');
  }finally{closeSync(fd);}
}
// The trusted synchronous observer must calculate the actual application state digest.
// The trusted synchronous writer must not recursively acquire the shared root lock.
export function runStorageTransaction(directory,id,before,after,context,observe,writer){
  const intent=encodeStorageIntent(id,before,after,context);
  if(typeof observe!=='function'||typeof writer!=='function')throw Error('Invalid transaction callbacks');
  return withSharedEvidenceWriter(directory,'STORAGE_TRANSACTION',root=>{
    if(observe(root)!==before)throw Error('Transaction pre-state mismatch');
    durable(root,id+'.transaction-intent',intent);
    if(writer(root)!==undefined)throw Error('Transaction writer must be synchronous');
    if(observe(root)!==after)throw Error('Transaction post-state mismatch');
    const done=completion(intent,after);
    durable(root,id+'.transaction-completion',done);
    return Object.freeze({id,intentDigest:sha(intent),digest:sha(done),before,after,
      state:'COMPLETION_RECORDED',atomicity:'UNVERIFIED',rollback:'NOT_PERFORMED',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  });
}
export function inspectStorageTransaction(directory,id,before,after,context,expectedIntent,expectedCompletion){
  hex(expectedIntent);
  const intent=encodeStorageIntent(id,before,after,context);
  if(sha(intent)!==expectedIntent||read(directory,id+'.transaction-intent')!==intent)throw Error('Transaction intent mismatch');
  let done;
  try{done=read(directory,id+'.transaction-completion');}catch(e){
    if(e.code!=='ENOENT')throw e;
    if(expectedCompletion!==null)throw Error('Expected transaction completion missing');
    return Object.freeze({id,intentDigest:expectedIntent,state:'INTERRUPTED_OR_IN_PROGRESS',
      disposition:'QUARANTINE_REQUIRED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  }
  hex(expectedCompletion);
  if(done!==completion(intent,after)||sha(done)!==expectedCompletion)throw Error('Transaction completion mismatch');
  return Object.freeze({id,intentDigest:expectedIntent,digest:expectedCompletion,state:'COMPLETION_RECORDED',
    currentState:'UNVERIFIED',atomicity:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
