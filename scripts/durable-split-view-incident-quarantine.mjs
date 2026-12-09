import {withSharedEvidenceWriter,assertPublicationAbsent} from './shared-evidence-writer-protocol.mjs';
// Phase 266: durable conflict evidence, never automatic resolution.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {realpathSync,mkdtempSync,openSync,closeSync,writeFileSync,fsyncSync,linkSync,rmSync,constants,fstatSync,readSync,opendirSync} from 'node:fs';
import {join} from 'node:path';
import {compareRegisterObservations} from './independent-split-view-detection.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
const MAX=2*1024*1024;
function hex(v){if(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))throw Error('Invalid split-view incident digest');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n)throw Error('Invalid incident tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid incident entry');
    return d.value;
  });
}
function capture(input){
  const a=tuple(input,9);
  let bytes=0;
  function primitive(v){
    if(Number.isSafeInteger(v))return v;
    if(typeof v!=='string'||v.length>720000)throw Error('Invalid incident primitive');
    bytes+=Buffer.byteLength(v);
    if(bytes>MAX)throw Error('Incident input budget exceeded');
    return v;
  }
  return a.map((v,i)=>i<6?tuple(v,[3,3,6,4,5,5][i]).map(primitive):primitive(v));
}
function reproduce(input){
  const a=capture(input),comparison=compareRegisterObservations(...a);
  if(comparison.disposition!=='QUARANTINE_REQUIRED')throw Error('No conflicting observations to quarantine');
  const observations=[a[0],a[1]].sort((x,y)=>x[1]<y[1]?-1:1);
  const body=JSON.stringify([1,comparison.digest,...observations,...a.slice(2)]);
  if(Buffer.byteLength(body)>MAX)throw Error('Incident storage budget exceeded');
  return {body,comparison};
}
function receipt(comparison,body){
  return Object.freeze({incident:comparison.digest,storageDigest:sha('PALACO-BOOK1-SPLIT-VIEW-CUSTODY-V1\0'+body),
    disposition:'QUARANTINE_REQUIRED',underlyingHistories:'UNVERIFIED',externalCustody:'UNVERIFIED',
    governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
export function persistSplitViewIncident(directory,...inputs){
  const {body,comparison}=reproduce(inputs);
  return withSharedEvidenceWriter(directory,'SPLIT_VIEW_INCIDENT',root=>{
  const stage=mkdtempSync(join(root,'.palaco-split-view-')),temp=join(stage,'incident');
  try{
    const fd=openSync(temp,'wx',0o600);
    try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}
    linkSync(temp,join(root,comparison.digest+'.split-view'));
    const dir=openSync(root,constants.O_RDONLY|constants.O_DIRECTORY);
    try{fsyncSync(dir);}finally{closeSync(dir);}
    return receipt(comparison,body);
  }finally{rmSync(stage,{recursive:true,force:true});}
  },root=>assertPublicationAbsent(root,comparison.digest+'.split-view'));
}
// Both incident identity and storage digest must be independently retained.
export function readSplitViewIncident(directory,incident,storagePin){
  hex(incident);hex(storagePin);
  if(typeof constants.O_NOFOLLOW!=='number'||typeof constants.O_NONBLOCK!=='number')throw Error('Unsupported incident inspection');
  const fd=openSync(join(realpathSync(directory),incident+'.split-view'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  let body;
  try{
    const before=fstatSync(fd,{bigint:true});
    if(!before.isFile()||before.size<1n||before.size>BigInt(MAX))throw Error('Invalid incident file');
    const buf=Buffer.alloc(Number(before.size)+1);let used=0;
    while(used<buf.length){const n=readSync(fd,buf,used,buf.length-used,null);if(!n)break;used+=n;}
    const after=fstatSync(fd,{bigint:true});
    if(BigInt(used)!==before.size||before.size!==after.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs)throw Error('Incident file changed');
    const raw=buf.subarray(0,used);
    body=raw.toString('utf8');
    if(!Buffer.from(body).equals(raw))throw Error('Invalid incident encoding');
  }finally{closeSync(fd);}
  if(sha('PALACO-BOOK1-SPLIT-VIEW-CUSTODY-V1\0'+body)!==storagePin)throw Error('Incident storage anchor mismatch');
  const parsed=tuple(JSON.parse(body),11);
  if(parsed[0]!==1||parsed[1]!==incident)throw Error('Incident identity mismatch');
  const replay=reproduce(parsed.slice(2));
  if(replay.body!==body||replay.comparison.digest!==incident)throw Error('Incident reproduction mismatch');
  return receipt(replay.comparison,body);
}
// Exact inventory relative to externally retained incident/storage pairs.
export function auditSplitViewIncidents(directory,pins){
  if(types.isProxy(pins)||!Array.isArray(pins)||pins.length>64)throw Error('Invalid incident inventory pins');
  const rows=Array.from({length:pins.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(pins,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid incident inventory entry');
    return tuple(d.value,2).map(hex);
  });
  const expected=rows.map(r=>r[0]+'.split-view').sort();
  if(new Set(expected).size!==expected.length)throw Error('Duplicate incident pin');
  const root=realpathSync(directory);
  function scan(){
    const names=[],dir=opendirSync(root);let count=0;
    try{for(let e;(e=dir.readSync())!==null;){
      if(++count>4096)throw Error('Incident directory limit');
      if(!e.name.endsWith('.split-view'))continue;
      if(!e.isFile()||!/^([0-9a-f]{64})\.split-view$/.test(e.name))throw Error('Invalid incident inventory file');
      names.push(e.name);
    }}finally{dir.closeSync();}
    if(JSON.stringify(names.sort())!==JSON.stringify(expected))throw Error('Incident inventory mismatch');
  }
  scan();
  const receipts=rows.map(r=>readSplitViewIncident(root,...r));
  scan();
  return Object.freeze({count:receipts.length,receipts:Object.freeze(receipts),integrity:'MATCHES_SUPPLIED_PINS',
    atomicity:'UNVERIFIED',freshness:'UNVERIFIED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
