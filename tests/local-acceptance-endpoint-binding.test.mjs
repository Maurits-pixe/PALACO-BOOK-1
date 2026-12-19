import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createHash} from 'node:crypto';
import {encodeLocalAcceptanceCases,verifyLocalFunctionalAcceptance} from '../scripts/local-functional-acceptance.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 321 identical responses on distinct loopback endpoints have distinct commitments',async()=>{
  const body='PALACO DEMO',servers=[];
  try{
    for(let i=0;i<2;i++){
      const s=createServer((req,res)=>{res.writeHead(200,{'Content-Type':'text/plain'});res.end(body);});
      servers.push(s);
      await new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',resolve);});
    }
    const cases=[['HOME','/',200,'text/plain',Buffer.byteLength(body),sha(body)]],casePin=encodeLocalAcceptanceCases(cases).digest;
    const build='a'.repeat(64),runtime='b'.repeat(64);
    const reports=await Promise.all(servers.map(s=>verifyLocalFunctionalAcceptance(s.address().port,build,runtime,cases,casePin)));
    const [a,b]=reports;
    assert.notEqual(a.digest,b.digest);
    for(let i=0;i<2;i++){
      const report=reports[i],port=servers[i].address().port,parsed=JSON.parse(report.encoded);
      assert.equal(parsed[0],2);assert.deepEqual(parsed[4],['http','127.0.0.1',port]);
      assert.equal(report.endpoint,'http://127.0.0.1:'+port);
      assert.equal(report.digest,sha('PALACO-BOOK1-LOCAL-FUNCTIONAL-ACCEPTANCE-V2\0'+report.encoded));
      assert.notEqual(report.digest,sha('PALACO-BOOK1-LOCAL-FUNCTIONAL-ACCEPTANCE-V1\0'+JSON.stringify([1,build,runtime,casePin,parsed[5]])));
      assert.equal(report.serviceProcessBinding,'UNVERIFIED');assert.equal(report.authorization,'DENY');
      assert.equal((await verifyLocalFunctionalAcceptance(port,build,runtime,cases,casePin)).digest,report.digest);
    }
  }finally{
    await Promise.all(servers.map(s=>{s.closeAllConnections();return new Promise(resolve=>s.close(resolve));}));
  }
});
