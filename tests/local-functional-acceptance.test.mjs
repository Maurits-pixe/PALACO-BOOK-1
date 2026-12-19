import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createHash} from 'node:crypto';
import {encodeLocalAcceptanceCases,verifyLocalFunctionalAcceptance} from '../scripts/local-functional-acceptance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 318 real loopback HTTP probes verify exact pinned responses and reject deviations',async()=>{
  const html='<html><body>PALACO DEMO</body></html>',json='{"demo":true}',denied='denied';
  const server=createServer((req,res)=>{
    const send=(status,mime,body,headers={})=>{res.writeHead(status,{'Content-Type':mime,...headers});res.end(body);};
    if(req.url==='/')send(200,'text/html; charset=utf-8',html);
    else if(req.url==='/health')send(200,'application/json',json);
    else if(req.url==='/restricted')send(403,'text/plain',denied);
    else if(req.url==='/redirect')send(302,'text/plain','',{Location:'https://example.invalid/'});
    else if(req.url==='/encoding')send(200,'text/plain','x',{'Content-Encoding':'gzip'});
    else if(req.url==='/oversize')send(200,'text/plain','too long');
    else if(req.url==='/stall')return;
    else send(404,'text/plain','missing');
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port,pin='a'.repeat(64),runtime='b'.repeat(64);
  const row=(id,path,status,mime,body)=>[id,path,status,mime,Buffer.byteLength(body),sha(body)];
  const cases=[row('HOME','/',200,'text/html',html),row('HEALTH','/health',200,'application/json',json),row('DENIED','/restricted',403,'text/plain',denied)];
  const casePin=encodeLocalAcceptanceCases(cases).digest;
  const check=(c=cases,p=encodeLocalAcceptanceCases(c).digest)=>verifyLocalFunctionalAcceptance(port,pin,runtime,c,p);
  try{
    const report=await check();
    assert.equal(report.caseCount,3);assert.equal(report.authorization,'DENY');
    assert.equal(report.offlineIsolation,'UNVERIFIED');assert.equal(report.databasePersistence,'NOT_TESTED');
    assert.equal((await check()).digest,report.digest);
    await assert.rejects(check(cases.slice(0,2),casePin),/case set mismatch/);
    await assert.rejects(check([row('WRONG','/',404,'text/html',html)]),/HTTP status mismatch/);
    await assert.rejects(check([row('WRONG','/',200,'text/plain',html)]),/header mismatch/);
    await assert.rejects(check([['WRONG','/',200,'text/html',Buffer.byteLength(html),pin]]),/commitment mismatch/);
    await assert.rejects(check([row('REDIRECT','/redirect',200,'text/plain','')]),/HTTP status mismatch/);
    await assert.rejects(check([row('ENCODING','/encoding',200,'text/plain','x')]),/header mismatch/);
    await assert.rejects(check([row('LARGE','/oversize',200,'text/plain','x')]),/byte limit/);
    await assert.rejects(check([row('STALL','/stall',200,'text/plain','')]),/request deadline/);
    for(const path of ['//example.invalid','/../secret','/x?y=1','/%2e%2e','https://example.invalid'])
      assert.throws(()=>encodeLocalAcceptanceCases([row('INVALID',path,200,'text/plain','')]),/Invalid acceptance path/);
    assert.throws(()=>encodeLocalAcceptanceCases([cases[0],cases[0]]),/case identity/);
    assert.throws(()=>encodeLocalAcceptanceCases(new Proxy(cases,{})),/Invalid acceptance cases/);
    await assert.rejects(verifyLocalFunctionalAcceptance(80,pin,runtime,cases,casePin),/Invalid loopback acceptance port/);
  }finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
});
