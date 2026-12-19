// Phase 308: dedicated offline vault with exact externally pinned receipt history.
// Trusted private stable root and cooperative writers required. No deletion or recovery.
import {createHash} from 'node:crypto';
import {realpathSync,lstatSync,readdirSync,openSync,closeSync,readSync,writeFileSync,fstatSync,fsyncSync,constants} from 'node:fs';
import {join} from 'node:path';
import {types} from 'node:util';
import {withSharedEvidenceWriter,assertSharedWriterIdle} from './shared-evidence-writer-protocol.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const ZERO='0'.repeat(64),DOMAIN='PALACO-BOOK1-VAULT-RECEIPT-V1\n',MAX=2*1024*1024;
const LOCK='.palaco-shared-writer-v1';
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid vault pin');return v;}
function rootOf(directory){
  if(process.platform!=='linux'||typeof directory!=='string'||!directory.length||directory.length>4096||directory.includes('\0'))throw Error('Invalid vault root or platform');
  const root=realpathSync(directory);if(!lstatSync(root).isDirectory())throw Error('Invalid vault root');return root;
}
function pinsOf(pins){
  if(types.isProxy(pins)||!Array.isArray(pins)||pins.length>64||Reflect.ownKeys(pins).length!==pins.length+1)throw Error('Invalid vault history pins');
  return Array.from({length:pins.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(pins,String(i));if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid vault history entry');return hex(d.value);
  });
}
function read(root,name,max){
  const path=join(root,name),st=lstatSync(path,{bigint:true});
  if(!st.isFile()||st.nlink!==1n||st.size>BigInt(max))throw Error('Invalid vault file');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const a=fstatSync(fd,{bigint:true}),fields=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink'];
    if(!a.isFile()||fields.some(k=>a[k]!==st[k]))throw Error('Vault file changed');
    const buf=Buffer.alloc(Number(a.size)+1);let n=0;
    while(n<buf.length){const got=readSync(fd,buf,n,buf.length-n,null);if(!got)break;n+=got;}
    const b=fstatSync(fd,{bigint:true}),named=lstatSync(path,{bigint:true});
    if(BigInt(n)!==a.size||fields.some(k=>a[k]!==b[k]||a[k]!==named[k]))throw Error('Vault file changed');
    return buf.subarray(0,n);
  }finally{closeSync(fd);}
}
function durable(root,name,bytes){
  const fd=openSync(join(root,name),constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
  const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
  try{fsyncSync(dir);}finally{closeSync(dir);}
}
export function encodeVaultReceipt(sequence,previous,context,object,size){
  for(const p of [previous,context,object])hex(p);
  if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||(sequence===1)!==(previous===ZERO)||
    !Number.isSafeInteger(size)||size<1||size>MAX)throw Error('Invalid vault receipt');
  return DOMAIN+JSON.stringify([1,sequence,previous,context,object,size]);
}
function replay(root,context,pins,locked){
  const before=lstatSync(root,{bigint:true}),names=new Set(locked?[LOCK]:[]),seen=new Set(),rows=[];
  let previous=ZERO,total=0;
  for(let i=0;i<pins.length;i++){
    const name=(i+1)+'.vault-receipt',bytes=read(root,name,2048),body=bytes.toString('utf8');
    if(!Buffer.from(body).equals(bytes)||!body.startsWith(DOMAIN)||sha(bytes)!==pins[i])throw Error('Vault receipt commitment mismatch');
    const row=JSON.parse(body.slice(DOMAIN.length));
    if(!Array.isArray(row)||row.length!==6||body!==encodeVaultReceipt(i+1,previous,context,row[4],row[5]))throw Error('Vault receipt continuity mismatch');
    const object=row[4],size=row[5],file=object+'.vault-object';
    if(seen.has(object))throw Error('Duplicate vault object');
    const data=read(root,file,MAX);
    if(data.length!==size||sha(data)!==object)throw Error('Vault object integrity mismatch');
    total+=size;if(total>64*1024*1024)throw Error('Vault byte budget');
    seen.add(object);names.add(name);names.add(file);rows.push([object,size]);previous=pins[i];
  }
  const actual=readdirSync(root);
  if(actual.length!==names.size||actual.some(n=>!names.has(n)))throw Error('Vault unexpected or incomplete inventory');
  const after=lstatSync(root,{bigint:true});
  if(!after.isDirectory()||['dev','ino','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))throw Error('Vault root changed');
  return {previous,total,rows};
}
export function inspectOfflineEvidenceVault(directory,context,historyPins){
  const root=rootOf(directory),pins=pinsOf(historyPins);hex(context);
  assertSharedWriterIdle(root);
  const a=replay(root,context,pins,false),b=replay(root,context,pins,false);
  if(JSON.stringify(a)!==JSON.stringify(b))throw Error('Vault replay changed');
  assertSharedWriterIdle(root);
  const encoded=JSON.stringify([1,context,pins,a.rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-VAULT-INSPECTION-V1\0'+encoded),context,head:a.previous,count:pins.length,totalBytes:a.total,
    integrity:'TWO_PASS_PINNED_HISTORY_MATCH',semanticEvidence:'UNVERIFIED',latestState:'EXTERNAL_PIN_REQUIRED',
    powerLossDurability:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
// Trusted caller supplies original evidence bytes and externally retained prior receipt pins.
// A failed write retains the shared lock. No automatic cleanup or rollback.
export function appendOfflineVaultEvidence(directory,context,historyPins,bytes,expectedObject){
  const root=rootOf(directory),pins=pinsOf(historyPins);hex(context);hex(expectedObject);
  if(types.isProxy(bytes)||!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>MAX)throw Error('Invalid vault payload');
  const data=Buffer.from(bytes);
  if(sha(data)!==expectedObject)throw Error('Vault payload pin mismatch');
  if(pins.length>=64)throw Error('Vault history limit');
  let prior,body;
  // Reuse the existing cooperative storage transaction lock on this dedicated root.
  return withSharedEvidenceWriter(root,'STORAGE_TRANSACTION',dir=>{
    durable(dir,expectedObject+'.vault-object',data);
    durable(dir,(pins.length+1)+'.vault-receipt',Buffer.from(body));
    const receipt=sha(body),next=[...pins,receipt];
    replay(dir,context,next,true);
    return Object.freeze({objectDigest:expectedObject,receiptDigest:receipt,historyPins:Object.freeze(next),state:'RECORDED_FOR_REVIEW',
      governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
  },dir=>{
    prior=replay(dir,context,pins,true);
    if(prior.rows.some(r=>r[0]===expectedObject))throw Error('Duplicate vault object');
    if(prior.total+data.length>64*1024*1024)throw Error('Vault byte budget');
    body=encodeVaultReceipt(pins.length+1,prior.previous,context,expectedObject,data.length);
  });
}
