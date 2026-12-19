// Phase 318: bounded loopback HTTP acceptance probes against a trusted test service.
// No external requests, redirects, application startup or database mutations.
// Loopback reachability is not evidence of offline network isolation or process identity.
import {request} from 'node:http';
import {createHash} from 'node:crypto';
import {types} from 'node:util';
const sha=v=>createHash('sha256').update(v).digest('hex');
function hex(v){if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))throw Error('Invalid acceptance pin');return v;}
function tuple(v,n){
  if(types.isProxy(v)||!Array.isArray(v)||v.length!==n||Reflect.ownKeys(v).length!==n+1)throw Error('Invalid acceptance tuple');
  return Array.from({length:n},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d||!Object.hasOwn(d,'value'))throw Error('Invalid acceptance entry');return d.value;
  });
}
function capture(cases){
  if(types.isProxy(cases)||!Array.isArray(cases)||cases.length<1||cases.length>16)throw Error('Invalid acceptance cases');
  const ids=new Set(),paths=new Set();
  return tuple(cases,cases.length).map(row=>{
    const [id,path,status,mime,size,pin]=tuple(row,6);
    if(typeof id!=='string'||!/^[A-Z0-9_]{1,64}$/.test(id)||ids.has(id))throw Error('Invalid acceptance case identity');
    if(typeof path!=='string'||path.length>256||!/^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*)?$/.test(path)||paths.has(path))
      throw Error('Invalid acceptance path');
    if(![200,400,401,403,404].includes(status)||!['text/html','application/json','text/plain'].includes(mime)||
      !Number.isSafeInteger(size)||size<0||size>262144)throw Error('Invalid acceptance response contract');
    hex(pin);ids.add(id);paths.add(path);return Object.freeze([id,path,status,mime,size,pin]);
  });
}
function probe(port,row){
  const [id,path,status,mime,size,pin]=row;
  return new Promise((resolve,reject)=>{
    let settled=false,req,timer;
    function finish(err,value){
      if(settled)return;settled=true;clearTimeout(timer);
      if(err){req?.destroy();reject(err);}else resolve(value);
    }
    req=request({hostname:'127.0.0.1',family:4,port,path,method:'GET',agent:false,
      maxHeaderSize:8192,headers:{'Accept-Encoding':'identity','Connection':'close','Accept':mime}},res=>{
      res.on('error',e=>finish(e));
      res.on('aborted',()=>finish(Error('Acceptance response aborted')));
      if(res.statusCode!==status){finish(Error('Acceptance HTTP status mismatch'));res.destroy();return;}
      const ct=res.headers['content-type'];
      if(typeof ct!=='string'||ct.split(';')[0].trim().toLowerCase()!==mime||
        (res.headers['content-encoding']!==undefined&&res.headers['content-encoding']!=='identity')||
        res.headers.location!==undefined){finish(Error('Acceptance response header mismatch'));res.destroy();return;}
      const hash=createHash('sha256');let n=0;
      res.on('data',chunk=>{
        if(settled)return;n+=chunk.length;
        if(n>size){finish(Error('Acceptance response byte limit'));res.destroy();return;}hash.update(chunk);
      });
      res.on('end',()=>{
        if(settled)return;
        if(!res.complete||n!==size||hash.digest('hex')!==pin){finish(Error('Acceptance response commitment mismatch'));return;}
        finish(null,[id,path,status,mime,n,pin]);
      });
    });
    timer=setTimeout(()=>finish(Error('Acceptance request deadline')),2000);
    req.on('error',e=>finish(e));req.end();
  });
}
// Explicit external case-set commitment; prevents silent removal of a required probe.
export function encodeLocalAcceptanceCases(cases){
  const rows=capture(cases);
  const encoded=JSON.stringify([1,rows]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-LOCAL-ACCEPTANCE-CASES-V1\0'+encoded)});
}
export async function verifyLocalFunctionalAcceptance(port,buildReportPin,runtimeBoundaryPin,cases,caseSetPin){
  for(const p of [buildReportPin,runtimeBoundaryPin,caseSetPin])hex(p);
  if(!Number.isSafeInteger(port)||port<1024||port>65535)throw Error('Invalid loopback acceptance port');
  const rows=capture(cases);
  if(encodeLocalAcceptanceCases(rows).digest!==caseSetPin)throw Error('Acceptance case set mismatch');
  const observed=[];
  for(const row of rows)observed.push(await probe(port,row));
  // V2 binds the observed HTTP endpoint; V1 omitted the port.
  const encoded=JSON.stringify([2,buildReportPin,runtimeBoundaryPin,caseSetPin,['http','127.0.0.1',port],observed]);
  return Object.freeze({encoded,digest:sha('PALACO-BOOK1-LOCAL-FUNCTIONAL-ACCEPTANCE-V2\0'+encoded),
    buildReportDigest:buildReportPin,runtimeBoundaryDigest:runtimeBoundaryPin,caseSetDigest:caseSetPin,
    endpoint:'http://127.0.0.1:'+port,caseCount:observed.length,acceptance:'PINNED_LOOPBACK_HTTP_RESPONSES_MATCH',serviceProcessBinding:'UNVERIFIED',
    applicationIdentity:'UNVERIFIED',offlineIsolation:'UNVERIFIED',browserInteraction:'NOT_TESTED',
    databasePersistence:'NOT_TESTED',governance:'HOLD',authorization:'DENY',recoveryExecution:'BLOCKED'});
}
