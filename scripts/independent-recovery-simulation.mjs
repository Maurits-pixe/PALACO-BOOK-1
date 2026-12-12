// Phase 298: read-only recovery analysis and bounded in-memory reconstruction.
// Fixed single-file state model; no execution, unlocking, or operational writes.
import {createHash} from 'node:crypto';
import {openSync,closeSync,readSync,fstatSync,lstatSync,realpathSync,constants} from 'node:fs';
import {join} from 'node:path';
import {inspectStorageTransaction,encodeStorageIntent} from './unified-storage-transaction.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX=2*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid recovery digest');return v;}
function payload(v,pin){
  hex(pin);
  if(typeof v!=='string'||v.length>Math.ceil(MAX/3)*4||v.length%4!==0)throw Error('Invalid recovery payload');
  const bytes=Buffer.from(v,'base64');
  if(bytes.length>MAX||bytes.toString('base64')!==v||sha(bytes)!==pin)throw Error('Recovery payload commitment mismatch');
  return bytes;
}
function readState(root){
  const path=join(root,'state'),named=lstatSync(path,{bigint:true});
  if(!named.isFile()||named.nlink!==1n||named.size>BigInt(MAX))throw Error('Invalid recovery state file');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const before=fstatSync(fd,{bigint:true}),fields=['dev','ino','size','mtimeNs','ctimeNs','nlink','mode'];
    if(!before.isFile()||fields.some(k=>before[k]!==named[k]))throw Error('Recovery state changed');
    const buf=Buffer.alloc(Number(before.size)+1);let n=0;
    while(n<buf.length){const got=readSync(fd,buf,n,buf.length-n,null);if(!got)break;n+=got;}
    const after=fstatSync(fd,{bigint:true}),end=lstatSync(path,{bigint:true});
    if(BigInt(n)!==before.size||fields.some(k=>before[k]!==after[k]||before[k]!==end[k]))throw Error('Recovery state changed');
    return sha(buf.subarray(0,n));
  }finally{closeSync(fd);}
}
function lockState(root){
  try{
    const st=lstatSync(join(root,'.palaco-shared-writer-v1'),{bigint:true});
    if(!st.isFile()||st.nlink!==1n)throw Error('Invalid recovery lock');
    return ['PRESENT',String(st.dev),String(st.ino),String(st.size),String(st.mtimeNs),String(st.ctimeNs)];
  }catch(e){if(e.code==='ENOENT')return ['ABSENT'];throw e;}
}
// Original and proposed state bytes must be independently retained and pinned.
// The fixed state file is read twice; reconstruction is entirely in memory.
export function simulateIndependentRecovery(directory,id,before,after,context,intentPin,completionPin,beforeBase64,afterBase64){
  if(process.platform!=='linux'||typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')
    throw Error('Unsupported recovery inspection platform');
  if(typeof directory!=='string'||!directory.length||directory.length>4096||directory.includes('\0'))throw Error('Invalid recovery root');
  hex(intentPin);if(completionPin!==null)hex(completionPin);
  if(before===after)throw Error('Ambiguous recovery transition');
  if(sha(encodeStorageIntent(id,before,after,context))!==intentPin)throw Error('Recovery intent pin mismatch');
  const original=payload(beforeBase64,before),proposed=payload(afterBase64,after);
  const root=realpathSync(directory),start=lstatSync(root,{bigint:true});
  if(!start.isDirectory())throw Error('Invalid recovery directory');
  const journal=inspectStorageTransaction(root,id,before,after,context,intentPin,completionPin);
  const lock=lockState(root),observed=readState(root);
  const classification=observed===before?'PRE_STATE':observed===after?'POST_STATE':'DIVERGENT_STATE';
  const replay=inspectStorageTransaction(root,id,before,after,context,intentPin,completionPin);
  const end=lstatSync(root,{bigint:true});
  if(JSON.stringify(journal)!==JSON.stringify(replay)||JSON.stringify(lock)!==JSON.stringify(lockState(root))||
    readState(root)!==observed||!end.isDirectory()||start.dev!==end.dev||start.ino!==end.ino||
    start.mtimeNs!==end.mtimeNs||start.ctimeNs!==end.ctimeNs)throw Error('Recovery observation changed');
  const disposition=journal.state!=='COMPLETION_RECORDED'||lock[0]!=='ABSENT'||classification!=='POST_STATE'?
    'QUARANTINE_REQUIRED':'COMPLETION_CONSISTENT_AT_OBSERVATION';
  const encoded=JSON.stringify([1,id,intentPin,completionPin,context,observed,classification,lock[0],sha(original),sha(proposed),disposition]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-RECOVERY-SIMULATION-V1\0'+encoded),
    id,intentDigest:intentPin,completionDigest:completionPin,observedDigest:observed,classification,
    lockObservation:lock[0],originalDigest:sha(original),proposedDigest:sha(proposed),disposition,
    reconstruction:'IN_MEMORY_PINNED_BYTES_ONLY',atomicity:'UNVERIFIED',powerLossDurability:'UNVERIFIED',
    operationalWrites:'NOT_PERFORMED',lockRelease:'NOT_PERFORMED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
