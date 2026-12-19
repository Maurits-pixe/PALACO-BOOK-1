import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,realpathSync,symlinkSync,rmSync,existsSync,lstatSync,fstatSync,openSync,readSync,closeSync,constants} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import fs from 'node:fs';
import {spawn,spawnSync} from 'node:child_process';
import {createServer} from 'node:net';
import {createServer as createHttpServer} from 'node:http';
import {once} from 'node:events';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
const require=createRequire(import.meta.url);
const sha=b=>createHash('sha256').update(b).digest('hex');
// Test-only application. No production data, credentials or public listener.
// Bound decoded bytes during consumption, not after arrayBuffer()/text().
async function readBoundedResponse(response,limit,label){
  if(!Number.isSafeInteger(limit)||limit<0)throw Error('Invalid response budget');
  if(!response.body)return Buffer.alloc(0);
  const chunks=[];let total=0;
  for await(const chunk of response.body){
    if(chunk.byteLength>limit-total)throw Error(label+' response budget');
    total+=chunk.byteLength;chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks,total);
}
// Bind the selected page to its exact, canonical loopback debugger URL.
function selectBrowserEndpoint(targets,port){
  if(!Number.isInteger(port)||port<1||port>65535||
    !Array.isArray(targets)||targets.length>256)throw Error('Invalid DevTools target inventory');
  const pages=targets.filter(t=>t?.type==='page'&&t.url==='about:blank');
  if(pages.length!==1)throw Error('Browser page target missing or ambiguous');
  const target=pages[0];
  if(typeof target.id!=='string'||target.id.length<1||target.id.length>128||
    /[^A-Za-z0-9_-]/.test(target.id))throw Error('Invalid DevTools target identity');
  if(targets.filter(t=>t?.id===target.id).length!==1)
    throw Error('Duplicate DevTools target identity');
  const canonical='ws://127.0.0.1:'+port+'/devtools/page/'+target.id;
  if(target.webSocketDebuggerUrl!==canonical)throw Error('Invalid local DevTools endpoint');
  return new URL(canonical);
}
// Reconcile the live CDP session with the page selected during discovery.
function verifyConnectedBrowserTarget(result,endpoint){
  const target=result?.targetInfo;
  const expected=endpoint.pathname.slice('/devtools/page/'.length);
  if(!target||target.targetId!==expected||target.type!=='page'||target.url!=='about:blank')
    throw Error('Connected DevTools target identity mismatch');
}
function verifyBrowserNavigation(result){
  if(!result||typeof result.frameId!=='string'||result.frameId.length<1||
    result.frameId.length>128||/[^A-Za-z0-9_-]/.test(result.frameId)||
    Object.hasOwn(result,'errorText')||
    (Object.hasOwn(result,'isDownload')&&result.isDownload!==false))
    throw Error('Browser navigation not confirmed');
}
// Read a small, regular port file from the private browser profile.
// Do not follow symlinks or block on special files substituted at open.
const portFileFields=['dev','ino','size','mode','nlink','uid','gid','mtimeNs','ctimeNs'];
function readDevToolsPortSnapshot(path){
  const before=lstatSync(path,{bigint:true});
  if(!before.isFile()||before.nlink!==1n)throw Error('Invalid DevTools port file type');
  if(before.size<1n)throw Error('DevTools port not ready');
  if(before.size>1024n)throw Error('DevTools port file budget');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const same=(a,b)=>a.isFile()&&b.isFile()&&portFileFields.every(k=>a[k]===b[k]);
  try{
    const opened=fstatSync(fd,{bigint:true});
    if(!same(before,opened))throw Error('DevTools port file changed');
    const bytes=Buffer.alloc(Number(opened.size));let offset=0;
    while(offset<bytes.length){
      const count=readSync(fd,bytes,offset,bytes.length-offset,null);
      if(!count)throw Error('DevTools port file changed');
      offset+=count;
    }
    if(readSync(fd,Buffer.alloc(1),0,1,null))throw Error('DevTools port file changed');
    const finalDescriptor=fstatSync(fd,{bigint:true}),finalName=lstatSync(path,{bigint:true});
    if(!same(opened,finalDescriptor)||!same(opened,finalName))
      throw Error('DevTools port file changed');
    return Object.freeze({text:bytes.toString('utf8'),
      identity:Object.freeze(portFileFields.map(k=>opened[k]))});
  }finally{closeSync(fd);}
}
function readDevToolsPortFile(path){return readDevToolsPortSnapshot(path).text;}
function verifyDevToolsPortContinuity(path,initial){
  const final=readDevToolsPortSnapshot(path);
  if(final.text!==initial.text||final.identity.some((v,i)=>v!==initial.identity[i]))
    throw Error('DevTools port file changed during discovery');
}
// A DevTools port file can appear before Chrome serves its target inventory.
// Retry read-only discovery within a single monotonic deadline; never replay UI writes.
async function discoverBrowserTarget(profile,browser,readError,budget=15000,now=()=>performance.now()){
  const deadline=now()+budget,portFile=join(profile,'DevToolsActivePort');
  let lastFailure=null,stage='NOT_STARTED',attempts=0;
  while(now()<deadline){
    const failure=readError();
    if(failure)throw failure;
    if(browser.exitCode!==null||browser.signalCode!==null)throw Error('Browser exited during discovery');
    try{
      attempts++;stage='PORT_FILE';
      const portSnapshot=readDevToolsPortSnapshot(portFile);
      const lines=portSnapshot.text.split('\n'),raw=lines[0];
      stage='PORT_VALIDATION';
      if(!/^[1-9][0-9]{0,4}$/.test(raw))throw Error('DevTools port not ready');
      const port=Number(raw);
      if(port>65535)throw Error('DevTools port out of range');
      const remaining=Math.floor(deadline-now());
      if(remaining<=0)break;
      stage='HTTP_DISCOVERY';
      const response=await fetch('http://127.0.0.1:'+port+'/json/list',{
        signal:AbortSignal.timeout(Math.min(2000,remaining)),redirect:'error'
      });
      stage='HTTP_STATUS';
      if(response.status!==200){await response.body?.cancel();throw Error('DevTools HTTP '+response.status);}
      stage='RESPONSE_BODY';
      const body=await readBoundedResponse(response,65536,'DevTools discovery');
      stage='TARGET_JSON';
      const targets=JSON.parse(body.toString('utf8'));
      stage='TARGET_IDENTITY';
      const endpoint=selectBrowserEndpoint(targets,port);
      if(now()>=deadline)break;
      stage='PORT_CONTINUITY';
      verifyDevToolsPortContinuity(portFile,portSnapshot);
      stage='PROCESS_CONTINUITY';
      const lateFailure=readError();
      if(lateFailure)throw lateFailure;
      if(browser.exitCode!==null||browser.signalCode!==null)
        throw Error('Browser exited during discovery');
      if(now()>=deadline)break;
      return Object.freeze({endpointHref:endpoint.href,portSnapshot});
    }catch(error){
      if(stage==='PROCESS_CONTINUITY')throw error;
      // Capture the stage and error together. A later unfinished attempt
      // must not change the attribution of a previously observed failure.
      lastFailure={stage,error,attempt:attempts};
    }
    const remaining=deadline-now();
    if(remaining>0)await new Promise(r=>setTimeout(r,Math.min(100,remaining)));
  }
  // Report only bounded, known diagnostic categories, never profile paths,
  // raw response bodies or arbitrary errors supplied by the peer.
  const lastError=lastFailure?.error;
  const allowedCodes=new Set(['ENOENT','EACCES','ECONNREFUSED','ECONNRESET','ETIMEDOUT','UND_ERR_SOCKET','UND_ERR_CONNECT_TIMEOUT']);
  const candidate=lastError?.cause?.code??lastError?.code;
  const code=allowedCodes.has(candidate)?candidate:
    lastError?.name==='TimeoutError'?'TIMEOUT':
    lastError?.name==='SyntaxError'?'INVALID_JSON':'UNCLASSIFIED';
  const knownReasons=new Map([
    ['DevTools port not ready','PORT_NOT_READY'],
    ['Invalid DevTools port file type','PORT_FILE_TYPE'],
    ['DevTools port file budget','PORT_FILE_BUDGET'],
    ['DevTools port file changed','PORT_FILE_CHANGED'],
    ['DevTools port file changed during discovery','PORT_FILE_CONTINUITY'],
    ['DevTools port out of range','PORT_OUT_OF_RANGE'],
    ['Browser page target missing or ambiguous','PAGE_MISSING_OR_AMBIGUOUS'],
    ['Invalid DevTools target inventory','INVALID_INVENTORY'],
    ['Invalid DevTools target identity','INVALID_TARGET_ID'],
    ['Duplicate DevTools target identity','DUPLICATE_TARGET_ID'],
    ['Invalid local DevTools endpoint','ENDPOINT_MISMATCH'],
    ['DevTools discovery response budget','RESPONSE_BUDGET']
  ]);
  const reason=lastFailure?(knownReasons.get(lastError?.message)??code):'NO_COMPLETED_FAILURE';
  throw Error('Browser DevTools readiness deadline: stage='+(lastFailure?.stage??'NONE')+
    ' reason='+reason+' attempts='+attempts+' failedAttempt='+(lastFailure?.attempt??0));
}

// Keep the successful discovery snapshot across the socket handoff.
// A changed handoff fails the acceptance test; do not reconnect or replay.
function verifyBrowserHandoff(profile,browser,readError,discovery){
  const checkProcess=()=>{
    const failure=readError();
    if(failure)throw failure;
    if(browser.exitCode!==null||browser.signalCode!==null)
      throw Error('Browser exited during connection handoff');
  };
  checkProcess();
  verifyDevToolsPortContinuity(join(profile,'DevToolsActivePort'),discovery.portSnapshot);
  checkProcess();
}

// Observe one opening attempt, including early closure and listener cleanup.
function awaitBrowserSocketOpen(ws,timeout=2000){
  return new Promise((resolve,reject)=>{
    if(ws.readyState===1){resolve();return;}
    if(ws.readyState!==0){reject(Error('CDP connection not opening'));return;}
    let timer,finished=false;
    function finish(error){
      if(finished)return;
      finished=true;clearTimeout(timer);
      ws.removeEventListener('open',onOpen);
      ws.removeEventListener('close',onClose);
      ws.removeEventListener('error',onError);
      if(error)reject(error);else resolve();
    }
    function onOpen(){
      finish(ws.readyState===1?null:Error('CDP connection not open'));
    }
    function onClose(){finish(Error('CDP connection closed during opening'));}
    function onError(){finish(Error('CDP connection failed'));}
    ws.addEventListener('open',onOpen);
    ws.addEventListener('close',onClose);
    ws.addEventListener('error',onError);
    timer=setTimeout(()=>finish(Error('CDP connection timeout')),timeout);
    // Reconcile state after registration, before awaiting an event.
    if(ws.readyState===1)onOpen();
    else if(ws.readyState!==0)onClose();
  });
}

// Keep discovery identity and browser continuity bound to every CDP command.
// A post-send failure is terminal: the command may have executed; never replay it.
async function sendVerifiedBrowserCommand(ws,discovery,verifyHandoff,id,method,params={},timeout=2000){
  const verify=()=>{
    verifyHandoff();
    if(ws.url!==discovery.endpointHref)throw Error('CDP socket endpoint mismatch');
    if(ws.readyState!==1)throw Error('CDP connection not open');
  };
  verify();
  const result=await sendBrowserCommand(ws,id,method,params,timeout);
  verify();
  return result;
}

// Latch the session after any failed command or overlapping invocation.
// A restored transport does not establish that an earlier mutation was harmless.
function createVerifiedBrowserCommandSession(ws,discovery,verifyHandoff,timeout=2000){
  let id=0,pending=false,halted=false;
  return async function command(method,params={}){
    if(halted)throw Error('CDP session halted');
    if(pending){
      halted=true;
      throw Error('CDP concurrent command rejected');
    }
    pending=true;
    try{
      const result=await sendVerifiedBrowserCommand(ws,discovery,verifyHandoff,++id,method,params,timeout);
      if(halted)throw Error('CDP session halted');
      return result;
    }catch(error){
      halted=true;
      throw error;
    }finally{
      pending=false;
    }
  };
}

// One command at a time; no automatic replay of browser mutations.
function sendBrowserCommand(ws,id,method,params={},timeout=2000){
  return new Promise((resolve,reject)=>{
    if(ws.readyState!==1){reject(Error('CDP connection not open'));return;}
    let timer,finished=false;
    function finish(error,result){
      if(finished)return;
      finished=true;clearTimeout(timer);
      ws.removeEventListener('message',onMessage);
      ws.removeEventListener('close',onClose);
      ws.removeEventListener('error',onError);
      if(error)reject(error);else resolve(result);
    }
    function onClose(){finish(Error('CDP connection closed'));}
    function onError(){finish(Error('CDP connection error'));}
    function onMessage(event){
      try{
        if(typeof event.data!=='string'||Buffer.byteLength(event.data)>256*1024)
          throw Error('CDP message budget or type');
        const response=JSON.parse(event.data);
        if(!response||typeof response!=='object'||Array.isArray(response))
          throw Error('Invalid CDP message');
        if(response.id!==id)return;
        if(Object.hasOwn(response,'error'))throw Error('CDP command rejected: '+method);
        if(!Object.hasOwn(response,'result')||!response.result||
          typeof response.result!=='object'||Array.isArray(response.result))
          throw Error('Invalid CDP command result');
        finish(null,response.result);
      }catch(error){finish(error);}
    }
    ws.addEventListener('message',onMessage);
    ws.addEventListener('close',onClose);
    ws.addEventListener('error',onError);
    timer=setTimeout(()=>finish(Error('CDP timeout '+method)),timeout);
    try{ws.send(JSON.stringify({id,method,params}));}catch(error){finish(error);}
  });
}

test('phase 328.5 actual Next API SQLite transaction rollback and restart persistence',{skip:process.platform!=='linux',timeout:80000},async()=>{
  const base=mkdtempSync(join(realpathSync(tmpdir()),'palaco-api-db-'));
  let child=null;
  const env={PATH:'/usr/bin:/bin',HOME:base,CI:'true',NEXT_TELEMETRY_DISABLED:'1',NODE_ENV:'production',TZ:'UTC',LANG:'C.UTF-8'};
  async function stop(){
    if(!child)return;
    const c=child;child=null;
    if(c.exitCode!==null||c.signalCode!==null)return;
    const closed=once(c,'close');
    try{process.kill(-c.pid,'SIGKILL');}catch(e){if(e.code!=='ESRCH')throw e;}
    await closed;
  }
  try{
    const modules=dirname(dirname(realpathSync(require.resolve('next/package.json'))));
    const cli=join(modules,'next/dist/bin/next');
    symlinkSync(modules,join(base,'node_modules'),'dir');
    mkdirSync(join(base,'pages/api'),{recursive:true});
    writeFileSync(join(base,'package.json'),JSON.stringify({name:'palaco-api-fixture',version:'1.0.0',private:true}));
    writeFileSync(join(base,'next.config.js'),"module.exports={experimental:{cpus:1},eslint:{ignoreDuringBuilds:true},serverExternalPackages:['better-sqlite3']};");
    writeFileSync(join(base,'pages/index.js'),[
      "import {useState,useEffect} from 'react';",
      "export default function Home(){",
      "const [status,setStatus]=useState('READY');const [busy,setBusy]=useState(false);const [hydrated,setHydrated]=useState(false);useEffect(()=>setHydrated(true),[]);",
      "async function save(){setBusy(true);try{const r=await fetch('/api/demo',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:'DEMO-001',invalid:false})});const b=await r.json();setStatus(r.status===201&&b.committed===true?'SAVED':r.status===409?'DUPLICATE':'FAILED');}catch{setStatus('FAILED');}finally{setBusy(false);}}",
      "return <main><h1>PALACO DATABASE DEMO</h1><button id='save-demo' disabled={busy||!hydrated} onClick={save}>Save demonstration</button><output id='demo-status' role='status' aria-live='polite'>{status}</output></main>}"
    ].join('\n'));
    writeFileSync(join(base,'pages/api/demo.js'),[
      "import Database from 'better-sqlite3';",
      "import {join} from 'node:path';",
      "export default function handler(req,res){",
      " if(!['GET','POST'].includes(req.method))return res.status(405).end();",
      " if(req.method==='POST'){const b=req.body;if(req.headers['content-type']!=='application/json'||!b||typeof b!=='object'||Array.isArray(b)||Object.keys(b).sort().join(',')!=='id,invalid'||!Object.hasOwn(b,'id')||!Object.hasOwn(b,'invalid')||!['DEMO-001','DEMO-002'].includes(b.id)||typeof b.invalid!=='boolean')return res.status(400).end();}",
      " const db=new Database(join(process.cwd(),'fixture.sqlite'));",
      " try{db.pragma('foreign_keys = ON');db.pragma('synchronous = FULL');",
      " db.exec('CREATE TABLE IF NOT EXISTS demo(id TEXT PRIMARY KEY NOT NULL,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS receipt(id TEXT PRIMARY KEY NOT NULL,demo_id TEXT NOT NULL REFERENCES demo(id))');",
      " if(req.method==='GET')return res.status(200).json({rows:db.prepare('SELECT * FROM demo ORDER BY id').all(),receipts:db.prepare('SELECT * FROM receipt ORDER BY id').all()});",
      " const b=req.body;",
      " try{db.transaction(()=>{db.prepare('INSERT INTO demo VALUES (?,?)').run(b.id,'PALACO FIXTURE');db.prepare('INSERT INTO receipt VALUES (?,?)').run('R-'+b.id,b.invalid?'MISSING':b.id)})();}",
      " catch(e){if(String(e.code).startsWith('SQLITE_CONSTRAINT'))return res.status(409).json({committed:false});throw e;}",
      " return res.status(201).json({committed:true});",
      " }finally{db.close();}}"
    ].join('\n'));
    const build=spawnSync(process.execPath,[cli,'build'],{cwd:base,env,encoding:'utf8',timeout:35000,maxBuffer:2*1024*1024,killSignal:'SIGKILL'});
    assert.equal(build.error,undefined);assert.equal(build.status,0,String(build.stderr).slice(-2000));
    async function start(){
      const listener=createServer();listener.listen(0,'127.0.0.1');await once(listener,'listening');
      const port=listener.address().port;await new Promise((resolve,reject)=>listener.close(e=>e?reject(e):resolve()));
      child=spawn(process.execPath,[cli,'start','--hostname','127.0.0.1','--port',String(port)],{cwd:base,env,detached:true,stdio:['ignore','pipe','pipe']});
      let failure=null,bytes=0;child.on('error',e=>{failure=e;});
      for(const stream of [child.stdout,child.stderr])stream.on('data',b=>{bytes+=b.length;if(bytes>1024*1024){failure=Error('Runtime log budget');try{process.kill(-child.pid,'SIGKILL');}catch{}}});
      const url='http://127.0.0.1:'+port+'/api/demo';
      async function request(method='GET',body,contentType='application/json'){
        const res=await fetch(url,{method,headers:{'Content-Type':contentType},body:body===undefined?undefined:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(2000)});
        const raw=(await readBoundedResponse(res,65536,'API')).toString('utf8');
        return {status:res.status,data:raw?JSON.parse(raw):null};
      }
      const deadline=Date.now()+8000;
      while(Date.now()<deadline){
        if(failure)throw failure;
        if(child.exitCode!==null||child.signalCode!==null)throw Error('API runtime exited');
        try{const response=await request();if(response.status===200){request.origin='http://127.0.0.1:'+port;return request;}}catch{}
        await new Promise(r=>setTimeout(r,100));
      }
      throw Error('API runtime readiness deadline');
    }
    const first=await start();
    const expected={rows:[{id:'DEMO-001',value:'PALACO FIXTURE'}],receipts:[{id:'R-DEMO-001',demo_id:'DEMO-001'}]};
    const databasePath=join(base,'fixture.sqlite');
    const databaseDigest=()=>sha(readFileSync(databasePath));
    const verifyCommittedState=async()=>assert.deepEqual(await first(),{status:200,data:expected});
    assert.deepEqual(await first(),{status:200,data:{rows:[],receipts:[]}});
    const emptyDigest=databaseDigest();
    const page=await fetch(first.origin+'/',{redirect:'error',signal:AbortSignal.timeout(2000)});
    assert.equal(page.status,200);
    assert.match(page.headers.get('content-type'),/^text\/html\b/);
    const markupBytes=await readBoundedResponse(page,2*1024*1024,'Fixture HTML');
    const markup=markupBytes.toString('utf8');
    assert.match(markup,/<button[^>]*id="save-demo"[^>]*>Save demonstration<\/button>/);
    assert.match(markup,/<output[^>]*id="demo-status"[^>]*>READY<\/output>/);
    const scripts=[...markup.matchAll(/<script[^>]+src="(\/_next\/static\/[^"]+\.js)"[^>]*>/g)].map(m=>m[1]);
    assert.ok(scripts.length>0&&scripts.length<=32);
    let scriptBytes=0;
    for(const src of new Set(scripts)){
      assert.match(src,/^\/_next\/static\/[A-Za-z0-9_./-]+\.js$/);
      assert.ok(!src.split('/').includes('..'));
      const asset=await fetch(first.origin+src,{redirect:'error',signal:AbortSignal.timeout(2000)});
      assert.equal(asset.status,200);assert.match(asset.headers.get('content-type'),/javascript/);
      const bytes=await readBoundedResponse(asset,8*1024*1024-scriptBytes,'Fixture script aggregate');
      scriptBytes+=bytes.length;
    }
    console.log(JSON.stringify({diagnostic:'ACTUAL_NEXT_FIXTURE_UI_DELIVERY',htmlDigest:sha(markup),scriptCount:new Set(scripts).size,scriptBytes,interaction:'NOT_EXECUTED_IN_BROWSER',authorization:'DENY'}));
    // Real browser, using Node 22 WebSocket and Chrome DevTools Protocol.
    // No installation, no --no-sandbox, no public debugger.
    const chrome=['/usr/bin/google-chrome','/usr/bin/google-chrome-stable','/usr/bin/chromium'].find(existsSync);
    let browserVerified=false;
    if(chrome){
      const profile=join(base,'chrome-profile');mkdirSync(profile,{mode:0o700});
      const browser=spawn(chrome,['--headless=new','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'--no-first-run','--disable-background-networking','--disable-extensions','--disable-component-update','--no-default-browser-check','about:blank'],{env,detached:true,stdio:['ignore','ignore','pipe']});
      let browserLogBytes=0,browserError=null;
      browser.stderr.on('data',chunk=>{
        browserLogBytes+=chunk.length;
        if(browserLogBytes>1024*1024&&!browserError){
          browserError=Error('Browser runtime log budget');
          try{process.kill(-browser.pid,'SIGKILL');}catch{}
        }
      });
      browser.on('error',e=>{browserError??=e;});
      let ws;
      const delay=()=>new Promise(r=>setTimeout(r,100));
      try{
        const discovery=await discoverBrowserTarget(profile,browser,()=>browserError,25000);
        const verifyHandoff=()=>verifyBrowserHandoff(profile,browser,()=>browserError,discovery);
        const endpoint=new URL(discovery.endpointHref);
        verifyHandoff();
        ws=new WebSocket(endpoint);
        await awaitBrowserSocketOpen(ws);
        verifyHandoff();
        const command=createVerifiedBrowserCommandSession(ws,discovery,verifyHandoff);
        async function evaluate(expression){
          const result=await command('Runtime.evaluate',{expression,returnByValue:true});
          assert.ok(!result.exceptionDetails,'Browser evaluation exception');return result.result.value;
        }
        async function waitFor(expression){
          const until=Date.now()+5000;
          while(Date.now()<until){if(await evaluate(expression))return;await delay();}
          throw Error('Browser state deadline');
        }
        verifyConnectedBrowserTarget(await command('Target.getTargetInfo'),endpoint);
        verifyHandoff();
        await command('Page.enable');
        await command('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
        const expectedPage=first.origin+'/';
        verifyBrowserNavigation(await command('Page.navigate',{url:expectedPage}));
        await waitFor("document.querySelector('#save-demo')?.disabled===false");
        assert.equal(await evaluate('location.href'),expectedPage);
        assert.equal(await evaluate("document.querySelector('#demo-status').textContent"),'READY');
        // Check the page and perform each mutation in the same evaluation.
        async function clickSave(){
          const clicked=await evaluate(`(()=>{if(location.href!==${JSON.stringify(expectedPage)})return false;const button=document.querySelector('#save-demo');if(!button||button.disabled)return false;button.click();return true;})()`);
          assert.equal(clicked,true,'Browser page or save control changed');
        }
        await clickSave();
        await waitFor("document.querySelector('#demo-status')?.textContent==='SAVED' && !document.querySelector('#save-demo').disabled");
        await verifyCommittedState();
        const savedDigest=databaseDigest();
        assert.notEqual(savedDigest,emptyDigest,'Successful UI save did not change database bytes');
        await clickSave();
        await waitFor("document.querySelector('#demo-status')?.textContent==='DUPLICATE' && !document.querySelector('#save-demo').disabled");
        await verifyCommittedState();
        assert.equal(databaseDigest(),savedDigest,'Duplicate UI save changed database bytes');
        browserVerified=true;
        console.log(JSON.stringify({diagnostic:'ACTUAL_CHROME_FIXTURE_INTERACTION',viewport:[390,844],hydration:'PASS',save:'PASS',duplicate:'PASS',inputMode:'DOM_CLICK',authorization:'DENY'}));
      }finally{
        if(ws)ws.close();
        if(browser.pid&&browser.exitCode===null&&browser.signalCode===null){const closed=once(browser,'close');try{process.kill(-browser.pid,'SIGKILL');}catch(e){if(e.code!=='ESRCH')throw e;}await closed;}
      }
    }else{
      console.log(JSON.stringify({diagnostic:'BROWSER_ACCEPTANCE_UNAVAILABLE',reason:'NO_PREINSTALLED_CHROME',authorization:'DENY'}));
      assert.deepEqual(await first('POST',{id:'DEMO-001',invalid:false}),{status:201,data:{committed:true}});
    }
    await verifyCommittedState();
    const committedDigest=databaseDigest();
    assert.notEqual(committedDigest,emptyDigest,'Successful save did not change database bytes');
    assert.deepEqual(await first('POST',{id:'DEMO-002',invalid:true}),{status:409,data:{committed:false}});
    await verifyCommittedState();
    assert.equal(databaseDigest(),committedDigest,'Rolled-back transaction changed database bytes');
    assert.deepEqual(await first('POST',{id:'DEMO-001',invalid:false}),{status:409,data:{committed:false}});
    await verifyCommittedState();
    assert.equal(databaseDigest(),committedDigest,'Duplicate API save changed database bytes');
    const beforeRejected=databaseDigest();
    const rejected=[null,[],{},'DEMO-002',{id:'DEMO-002'},{id:'DEMO-003',invalid:false},{id:'DEMO-002',invalid:'false'},{id:'DEMO-002',invalid:false,extra:true}];
    for(const input of rejected){
      assert.deepEqual(await first('POST',input),{status:400,data:null});
      assert.equal(sha(readFileSync(databasePath)),beforeRejected,'Rejected input changed database bytes');
    }
    assert.deepEqual(await first('POST',{id:'DEMO-002',invalid:false},'text/plain'),{status:400,data:null});
    assert.deepEqual(await first('DELETE'),{status:405,data:null});
    assert.equal(sha(readFileSync(databasePath)),beforeRejected,'Rejected method or media type changed database bytes');
    assert.deepEqual(await first(),{status:200,data:expected});
    assert.equal(databaseDigest(),committedDigest,'Rejected operations changed committed database bytes');
    await stop();
    assert.equal(databaseDigest(),committedDigest,'Server stop changed committed database bytes');
    const second=await start();
    assert.deepEqual(await second(),{status:200,data:expected});
    assert.equal(databaseDigest(),committedDigest,'Server restart changed committed database bytes');
    await stop();
    const Database=require('better-sqlite3');
    const db=new Database(join(base,'fixture.sqlite'),{readonly:true,fileMustExist:true});
    try{
      assert.equal(db.pragma('integrity_check',{simple:true}),'ok');
      assert.deepEqual(db.pragma('foreign_key_check'),[]);
      assert.deepEqual(db.prepare('SELECT * FROM demo ORDER BY id').all(),expected.rows);
      assert.deepEqual(db.prepare('SELECT * FROM receipt ORDER BY id').all(),expected.receipts);
    }finally{db.close();}
    console.log(JSON.stringify({diagnostic:'ACTUAL_NEXT_SQLITE_API_RESTART',digest:sha(JSON.stringify([1,expected.rows,expected.receipts])),commit:'PASS',rollback:'PASS',duplicate:'PASS',restart:'PASS',integrity:'PASS',rejectedInputs:rejected.length+2,rejectedDatabaseBytes:'UNCHANGED',uiDelivery:'HTML_AND_SCRIPT_HTTP_TEST',browserInteraction:browserVerified?'DOM_CLICK_PASS':'NOT_TESTED',networkIsolation:'NOT_ENFORCED',authorization:'DENY'}));
  }finally{await stop();rmSync(base,{recursive:true,force:true});}
});

test('phase 354 DevTools discovery tolerates a published port before target readiness',{timeout:10000},async()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-ready-'));
  const browser={exitCode:null,signalCode:null};
  let requests=0;
  const server=createHttpServer((req,res)=>{
    requests++;
    if(requests===1){req.socket.destroy();return;}
    res.setHeader('Content-Type','application/json');
    if(requests===2){res.statusCode=503;res.end('{}');return;}
    if(requests===3){res.end('[]');return;}
    res.end(JSON.stringify([{id:'fixture',type:'page',url:'about:blank',
      webSocketDebuggerUrl:'ws://127.0.0.1:'+server.address().port+'/devtools/page/fixture'}]));
  });
  try{
    server.listen(0,'127.0.0.1');await once(server,'listening');
    writeFileSync(join(profile,'DevToolsActivePort'),String(server.address().port)+'\n/devtools/browser/fixture\n');
    const discovery=await discoverBrowserTarget(profile,browser,()=>null,5000);
    const endpoint=new URL(discovery.endpointHref);
    assert.equal(endpoint.pathname,'/devtools/page/fixture');assert.equal(requests,4);
    browser.exitCode=1;
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>null,1000),/Browser exited during discovery/);
    browser.exitCode=null;
    rmSync(join(profile,'DevToolsActivePort'));
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>null,200),/Browser DevTools readiness deadline/);
    assert.equal(requests,4);
  }finally{
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
    rmSync(profile,{recursive:true,force:true});
  }
});

test('phase 355 fixture responses enforce decoded-byte budgets while streaming',async()=>{
  function fixture(parts){
    let delivered=0,cancelled=false;
    const body=new ReadableStream({
      pull(controller){
        if(delivered===parts.length){controller.close();return;}
        controller.enqueue(Uint8Array.from(parts[delivered++]));
      },
      cancel(){cancelled=true;}
    },{highWaterMark:0});
    return {response:new Response(body),state:()=>({delivered,cancelled})};
  }
  const exact=fixture([[1,2],[3,4]]);
  assert.deepEqual(await readBoundedResponse(exact.response,4,'Fixture'),Buffer.from([1,2,3,4]));
  assert.deepEqual(exact.state(),{delivered:2,cancelled:false});
  const oversized=fixture([[1,2],[3,4,5],[6],[7]]);
  await assert.rejects(readBoundedResponse(oversized.response,4,'Fixture'),/Fixture response budget/);
  assert.deepEqual(oversized.state(),{delivered:2,cancelled:true});
  const exhausted=fixture([[1],[2]]);
  await assert.rejects(readBoundedResponse(exhausted.response,0,'Fixture script aggregate'),/Fixture script aggregate response budget/);
  assert.deepEqual(exhausted.state(),{delivered:1,cancelled:true});
  assert.deepEqual(await readBoundedResponse(new Response(null),0,'Empty'),Buffer.alloc(0));
  await assert.rejects(readBoundedResponse(new Response(null),-1,'Invalid'),/Invalid response budget/);
  const unicode=new Response('é');
  await assert.rejects(readBoundedResponse(unicode,1,'UTF-8'),/UTF-8 response budget/);
});

test('phase 356 CDP command settlement removes listeners and never replays requests',async()=>{
  class FixtureSocket extends EventTarget{
    readyState=1;
    sent=[];
    listeners=new Map();
    addEventListener(type,fn,...options){
      if(!this.listeners.has(type))this.listeners.set(type,new Set());
      this.listeners.get(type).add(fn);super.addEventListener(type,fn,...options);
    }
    removeEventListener(type,fn,...options){
      this.listeners.get(type)?.delete(fn);super.removeEventListener(type,fn,...options);
    }
    send(data){this.sent.push(JSON.parse(data));}
    message(data){this.dispatchEvent(new MessageEvent('message',{data}));}
    count(){return [...this.listeners.values()].reduce((n,set)=>n+set.size,0);}
  }
  async function scenario(action,expected){
    const ws=new FixtureSocket();
    const result=sendBrowserCommand(ws,7,'Runtime.evaluate',{expression:'1'},100);
    action(ws);
    if(expected instanceof RegExp)await assert.rejects(result,expected);
    else assert.deepEqual(await result,expected);
    assert.equal(ws.count(),0);assert.equal(ws.sent.length,1);
  }
  await scenario(ws=>{
    ws.message(JSON.stringify({method:'Page.loadEventFired',params:{}}));
    ws.message(JSON.stringify({id:6,result:{ignored:true}}));
    assert.equal(ws.count(),3);
    ws.message(JSON.stringify({id:7,result:{value:1}}));
  },{value:1});
  await scenario(ws=>ws.dispatchEvent(new Event('close')),/CDP connection closed/);
  await scenario(ws=>ws.dispatchEvent(new Event('error')),/CDP connection error/);
  await scenario(ws=>ws.message('{'),/JSON|Expected|Unexpected/);
  await scenario(ws=>ws.message('x'.repeat(256*1024+1)),/CDP message budget or type/);
  await scenario(ws=>ws.message(JSON.stringify({id:7,error:{message:'failure'}})),/CDP command rejected/);
  await scenario(ws=>ws.message(JSON.stringify({id:7,result:null})),/Invalid CDP command result/);
  await scenario(()=>{},/CDP timeout/);
  const closed=new FixtureSocket();closed.readyState=3;
  await assert.rejects(sendBrowserCommand(closed,8,'Page.enable'),/CDP connection not open/);
  assert.equal(closed.count(),0);assert.equal(closed.sent.length,0);
  const broken=new FixtureSocket();broken.send=()=>{throw Error('fixture send failure');};
  await assert.rejects(sendBrowserCommand(broken,9,'Page.enable'),/fixture send failure/);
  assert.equal(broken.count(),0);
});

test('phase 357 CDP opening settles exactly once and releases every listener',async()=>{
  class OpeningSocket extends EventTarget{
    readyState=0;
    listeners=new Map();
    addEventListener(type,fn,...options){
      if(!this.listeners.has(type))this.listeners.set(type,new Set());
      this.listeners.get(type).add(fn);super.addEventListener(type,fn,...options);
    }
    removeEventListener(type,fn,...options){
      this.listeners.get(type)?.delete(fn);super.removeEventListener(type,fn,...options);
    }
    count(){return [...this.listeners.values()].reduce((n,set)=>n+set.size,0);}
  }
  async function scenario(action,expected){
    const ws=new OpeningSocket();
    const result=awaitBrowserSocketOpen(ws,100);
    assert.equal(ws.count(),3);
    action(ws);
    if(expected)await assert.rejects(result,expected);
    else await result;
    assert.equal(ws.count(),0);
    ws.dispatchEvent(new Event('error'));
    ws.dispatchEvent(new Event('close'));
    assert.equal(ws.count(),0);
  }
  await scenario(ws=>{ws.readyState=1;ws.dispatchEvent(new Event('open'));});
  await scenario(ws=>{ws.readyState=3;ws.dispatchEvent(new Event('close'));},/CDP connection closed during opening/);
  await scenario(ws=>ws.dispatchEvent(new Event('error')),/CDP connection failed/);
  await scenario(ws=>ws.dispatchEvent(new Event('open')),/CDP connection not open/);
  await scenario(()=>{},/CDP connection timeout/);
  const ready=new OpeningSocket();ready.readyState=1;
  await awaitBrowserSocketOpen(ready);assert.equal(ready.count(),0);
  for(const state of [2,3]){
    const closed=new OpeningSocket();closed.readyState=state;
    await assert.rejects(awaitBrowserSocketOpen(closed),/CDP connection not opening/);
    assert.equal(closed.count(),0);
  }
  const changed=new OpeningSocket();
  const add=changed.addEventListener.bind(changed);
  changed.addEventListener=(type,fn,...options)=>{
    add(type,fn,...options);
    if(type==='error')changed.readyState=1;
  };
  await awaitBrowserSocketOpen(changed);
  assert.equal(changed.count(),0);
});

test('phase 358 DevTools discovery binds one unique page to its canonical endpoint',()=>{
  const port=9222,canonical='ws://127.0.0.1:'+port+'/devtools/page/fixture';
  const page={id:'fixture',type:'page',url:'about:blank',webSocketDebuggerUrl:canonical};
  assert.equal(selectBrowserEndpoint([page],port).href,canonical);
  assert.equal(selectBrowserEndpoint([{id:'worker',type:'worker'},page],port).href,canonical);
  for(const inventory of [null,{},Array(257).fill(null)])
    assert.throws(()=>selectBrowserEndpoint(inventory,port),/Invalid DevTools target inventory/);
  for(const badPort of [0,65536,'9222',1.5])
    assert.throws(()=>selectBrowserEndpoint([page],badPort),/Invalid DevTools target inventory/);
  assert.throws(()=>selectBrowserEndpoint([],port),/Browser page target missing or ambiguous/);
  assert.throws(()=>selectBrowserEndpoint([page,{...page,id:'second'}],port),/Browser page target missing or ambiguous/);
  assert.throws(()=>selectBrowserEndpoint([page,{id:'fixture',type:'worker'}],port),/Duplicate DevTools target identity/);
  for(const id of [undefined,'','a/b','a%2fb','fixture\n','a'.repeat(129)])
    assert.throws(()=>selectBrowserEndpoint([{...page,id}],port),/Invalid DevTools target identity/);
  for(const endpoint of [
    'ws://127.0.0.1:9222/devtools/page/other',
    'ws://127.0.0.1:9223/devtools/page/fixture',
    'ws://localhost:9222/devtools/page/fixture',
    'ws://127.1:9222/devtools/page/fixture',
    'ws://127.0.0.1:9222/devtools/page/%66ixture',
    'ws://127.0.0.1:9222/devtools/page/../page/fixture',
    canonical+'?x=1',canonical+'#x',canonical+'\n',
    'ws://user@127.0.0.1:9222/devtools/page/fixture',
    canonical.replace('ws:','wss:')
  ])assert.throws(()=>selectBrowserEndpoint([{...page,webSocketDebuggerUrl:endpoint}],port),/Invalid local DevTools endpoint/);
});

test('phase 359 live browser target and navigation must match before UI mutations',()=>{
  const endpoint=new URL('ws://127.0.0.1:9222/devtools/page/fixture');
  const targetInfo={targetId:'fixture',type:'page',url:'about:blank'};
  assert.doesNotThrow(()=>verifyConnectedBrowserTarget({targetInfo},endpoint));
  for(const result of [null,{}, {targetInfo:{...targetInfo,targetId:'other'}},
    {targetInfo:{...targetInfo,type:'worker'}},{targetInfo:{...targetInfo,url:'http://127.0.0.1:1234/'}}])
    assert.throws(()=>verifyConnectedBrowserTarget(result,endpoint),/Connected DevTools target identity mismatch/);
  assert.doesNotThrow(()=>verifyBrowserNavigation({frameId:'frame-1',loaderId:'loader-1'}));
  assert.doesNotThrow(()=>verifyBrowserNavigation({frameId:'frame-1',isDownload:false}));
  for(const result of [null,{}, {frameId:''},{frameId:1},{frameId:'bad/frame'},
    {frameId:'a'.repeat(129)},{frameId:'frame-1',errorText:'net::ERR_ABORTED'},
    {frameId:'frame-1',isDownload:true},{frameId:'frame-1',isDownload:'false'}])
    assert.throws(()=>verifyBrowserNavigation(result),/Browser navigation not confirmed/);
});

test('phase 361 DevTools readiness diagnostics and late browser exit remain fail-closed',{timeout:10000},async()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-diagnostics-'));
  const browser={exitCode:null,signalCode:null};
  let mode='invalid',requests=0;
  const server=createHttpServer((req,res)=>{
    requests++;
    res.setHeader('Content-Type','application/json');
    const endpoint='ws://127.0.0.1:'+server.address().port+'/devtools/page/fixture';
    if(mode==='exit')browser.exitCode=1;
    res.end(JSON.stringify([{id:'fixture',type:'page',url:'about:blank',
      webSocketDebuggerUrl:mode==='invalid'?endpoint+'?private-marker=not-for-logs':endpoint}]));
  });
  try{
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>null,200),error=>{
      assert.match(error.message,/stage=PORT_FILE reason=ENOENT attempts=\d+/);
      assert.ok(!error.message.includes(profile));return true;
    });
    // No attempt completed when the initial deadline is already exhausted.
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>null,0),
      /stage=NONE reason=NO_COMPLETED_FAILURE attempts=0 failedAttempt=0/);
    server.listen(0,'127.0.0.1');await once(server,'listening');
    writeFileSync(join(profile,'DevToolsActivePort'),String(server.address().port)+'\n/devtools/browser/fixture\n');
    // Force the phase 362 race without relying on runner scheduling:
    // first HTTP response fails identity validation; second attempt runs
    // out of monotonic time before opening another HTTP connection.
    let clock=0,checks=0;
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>{
      if(++checks===2)clock=5000;
      return null;
    },5000,()=>clock),error=>{
      assert.match(error.message,/stage=TARGET_IDENTITY reason=ENDPOINT_MISMATCH attempts=2 failedAttempt=1$/);
      assert.ok(!error.message.includes('private-marker'));return true;
    });
    assert.equal(checks,2);assert.equal(requests,1);
    mode='exit';requests=0;
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>null,2000),/Browser exited during discovery/);
    assert.equal(requests,1);
    browser.exitCode=null;mode='valid';requests=0;
    // A valid response arriving before the deadline is still rejected if
    // the final process continuity check consumes the remaining time.
    clock=0;checks=0;
    await assert.rejects(discoverBrowserTarget(profile,browser,()=>{
      if(++checks===2)clock=5000;
      return null;
    },5000,()=>clock),/stage=NONE reason=NO_COMPLETED_FAILURE attempts=1 failedAttempt=0$/);
    assert.equal(requests,1);assert.equal(checks,2);
    requests=0;
    assert.equal(new URL((await discoverBrowserTarget(profile,browser,()=>null,2000)).endpointHref).pathname,'/devtools/page/fixture');
    assert.equal(requests,1);
  }finally{
    server.closeAllConnections();
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    rmSync(profile,{recursive:true,force:true});
  }
});

test('phase 364 DevTools port file reads are bounded and reject unsafe file types',{skip:process.platform!=='linux'},()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-port-'));
  const path=join(profile,'DevToolsActivePort'),original=join(profile,'original');
  try{
    assert.throws(()=>readDevToolsPortFile(path),{code:'ENOENT'});
    mkdirSync(path);
    assert.throws(()=>readDevToolsPortFile(path),/Invalid DevTools port file type/);
    rmSync(path,{recursive:true});
    writeFileSync(original,'9222\n/devtools/browser/fixture\n');
    symlinkSync(original,path);
    assert.throws(()=>readDevToolsPortFile(path),/Invalid DevTools port file type/);
    rmSync(path);
    writeFileSync(path,'');
    assert.throws(()=>readDevToolsPortFile(path),/DevTools port not ready/);
    writeFileSync(path,Buffer.alloc(1025,65));
    assert.throws(()=>readDevToolsPortFile(path),/DevTools port file budget/);
    writeFileSync(path,Buffer.alloc(1024,65));
    assert.equal(Buffer.byteLength(readDevToolsPortFile(path)),1024);
    const valid='9222\n/devtools/browser/fixture\n';
    writeFileSync(path,valid);
    assert.equal(readDevToolsPortFile(path),valid);
  }finally{rmSync(profile,{recursive:true,force:true});}
});

test('phase 365 port file descriptor continuity under real filesystem mutations',{skip:process.platform!=='linux'},()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-port-race-'));
  const path=join(profile,'DevToolsActivePort'),alias=join(profile,'alias');
  const valid='9222\n/devtools/browser/fixture\n';
  const real={open:fs.openSync,read:fs.readSync,close:fs.closeSync};
  function restore(){
    fs.openSync=real.open;fs.readSync=real.read;fs.closeSync=real.close;syncBuiltinESMExports();
  }
  try{
    writeFileSync(path,valid);
    fs.linkSync(path,alias);
    assert.throws(()=>readDevToolsPortFile(path),/Invalid DevTools port file type/);
    rmSync(alias);
    for(const mode of ['replace-before-open','replace-after-read','truncate','grow','mtime','read-error','partial-read']){
      writeFileSync(path,valid);
      let descriptor,reads=0,closes=0,mutated=false;
      fs.openSync=function(name,...args){
        if(name!==path||typeof args[0]!=='number'||!(args[0]&constants.O_NOFOLLOW))
          return real.open(name,...args);
        if(mode==='replace-before-open'){
          fs.renameSync(path,alias);
          writeFileSync(path,valid);
          mutated=true;
        }
        descriptor=real.open(name,...args);return descriptor;
      };
      fs.readSync=function(fd,buffer,offset,length,position){
        if(fd!==descriptor)return real.read(fd,buffer,offset,length,position);
        reads++;
        if(mode==='read-error')throw Error('fixture read failure');
        if(mode==='partial-read')return real.read(fd,buffer,offset,Math.min(length,3),position);
        if(reads===1&&mode==='truncate'){
          fs.truncateSync(path,0);mutated=true;
        }
        const count=real.read(fd,buffer,offset,length,position);
        if(reads===1){
          if(mode==='replace-after-read'){
            fs.renameSync(path,alias);writeFileSync(path,valid);mutated=true;
          }else if(mode==='grow'){
            fs.appendFileSync(path,'extra');mutated=true;
          }else if(mode==='mtime'){
            fs.utimesSync(path,1,1);mutated=true;
          }
        }
        return count;
      };
      fs.closeSync=function(fd){if(fd===descriptor)closes++;return real.close(fd);};
      syncBuiltinESMExports();
      try{
        if(mode==='partial-read'){
          assert.equal(readDevToolsPortFile(path),valid);
          assert.ok(reads>2);
        }else{
          assert.throws(()=>readDevToolsPortFile(path),mode==='read-error'?/fixture read failure/:/DevTools port file changed/);
          if(mode==='replace-before-open')assert.equal(reads,0);
          else assert.ok(reads>=1);
          if(mode!=='read-error')assert.equal(mutated,true);
        }
        assert.equal(closes,1,'Descriptor must close exactly once: '+mode);
      }finally{restore();if(existsSync(alias))rmSync(alias);}
    }
  }finally{restore();rmSync(profile,{recursive:true,force:true});}
});

test('phase 366 browser discovery rejects a replaced or modified port snapshot',{skip:process.platform!=='linux',timeout:10000},async()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-port-continuity-'));
  const path=join(profile,'DevToolsActivePort'),old=join(profile,'old-port');
  const browser={exitCode:null,signalCode:null};
  let requests=0,mode='replace',valid;
  const server=createHttpServer((req,res)=>{
    requests++;
    if(requests===1){
      if(mode==='replace'){fs.renameSync(path,old);writeFileSync(path,valid);}
      else if(mode==='mtime')fs.utimesSync(path,1,1);
    }
    res.setHeader('Content-Type','application/json');
    res.end(JSON.stringify([{id:'fixture',type:'page',url:'about:blank',
      webSocketDebuggerUrl:'ws://127.0.0.1:'+server.address().port+'/devtools/page/fixture'}]));
  });
  try{
    server.listen(0,'127.0.0.1');await once(server,'listening');
    valid=String(server.address().port)+'\n/devtools/browser/fixture\n';
    for(const variant of ['replace','mtime','stable']){
      mode=variant;requests=0;
      writeFileSync(path,valid);
      const initial=readDevToolsPortSnapshot(path);
      assert.ok(Object.isFrozen(initial)&&Object.isFrozen(initial.identity));
      const discovery=await discoverBrowserTarget(profile,browser,()=>null,5000);
      const endpoint=new URL(discovery.endpointHref);
      assert.equal(endpoint.pathname,'/devtools/page/fixture');
      assert.equal(requests,variant==='stable'?1:2);
      if(variant==='stable')assert.doesNotThrow(()=>verifyDevToolsPortContinuity(path,initial));
      else assert.throws(()=>verifyDevToolsPortContinuity(path,initial),/DevTools port file changed during discovery/);
      if(existsSync(old))rmSync(old);
    }
  }finally{
    server.closeAllConnections();
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    rmSync(profile,{recursive:true,force:true});
  }
});

test('phase 367 discovery handoff retains the original immutable port identity',{skip:process.platform!=='linux',timeout:10000},async()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-handoff-'));
  const path=join(profile,'DevToolsActivePort'),old=join(profile,'old-port');
  const browser={exitCode:null,signalCode:null};
  let requests=0;
  const server=createHttpServer((req,res)=>{
    requests++;
    res.setHeader('Content-Type','application/json');
    res.end(JSON.stringify([{id:'fixture',type:'page',url:'about:blank',
      webSocketDebuggerUrl:'ws://127.0.0.1:'+server.address().port+'/devtools/page/fixture'}]));
  });
  try{
    server.listen(0,'127.0.0.1');await once(server,'listening');
    const valid=String(server.address().port)+'\n/devtools/browser/fixture\n';
    for(const mode of ['stable','replace','mtime','exit','signal','error','late-exit']){
      writeFileSync(path,valid);requests=0;
      browser.exitCode=null;browser.signalCode=null;
      const discovery=await discoverBrowserTarget(profile,browser,()=>null,5000);
      assert.ok(Object.isFrozen(discovery)&&Object.isFrozen(discovery.portSnapshot)&&Object.isFrozen(discovery.portSnapshot.identity));
      assert.throws(()=>{discovery.endpointHref='ws://127.0.0.1:1/devtools/page/other';},TypeError);
      assert.doesNotThrow(()=>verifyBrowserHandoff(profile,browser,()=>null,discovery));
      let checks=0;
      const readError=()=>{
        checks++;
        if(mode==='error')return Error('fixture browser error');
        if(mode==='late-exit'&&checks===2)browser.exitCode=1;
        return null;
      };
      if(mode==='replace'){fs.renameSync(path,old);writeFileSync(path,valid);}
      if(mode==='mtime')fs.utimesSync(path,1,1);
      if(mode==='exit')browser.exitCode=1;
      if(mode==='signal')browser.signalCode='SIGTERM';
      const verify=()=>verifyBrowserHandoff(profile,browser,readError,discovery);
      if(mode==='stable'){assert.doesNotThrow(verify);assert.equal(checks,2);}
      else if(mode==='replace'||mode==='mtime')assert.throws(verify,/DevTools port file changed during discovery/);
      else if(mode==='error')assert.throws(verify,/fixture browser error/);
      else assert.throws(verify,/Browser exited during connection handoff/);
      assert.equal(requests,1,'Handoff must not repeat discovery');
      if(existsSync(old))rmSync(old);
    }
  }finally{
    server.closeAllConnections();
    if(server.listening)await new Promise(resolve=>server.close(resolve));
    rmSync(profile,{recursive:true,force:true});
  }
});

test('phase 368 CDP command boundary verifies socket and original port before and after each command',{skip:process.platform!=='linux'},async()=>{
  const profile=mkdtempSync(join(realpathSync(tmpdir()),'palaco-devtools-command-'));
  const path=join(profile,'DevToolsActivePort'),old=join(profile,'old-port');
  const endpointHref='ws://127.0.0.1:12345/devtools/page/fixture';
  const valid='12345\n/devtools/browser/fixture\n';
  class FixtureSocket extends EventTarget{
    url=endpointHref;
    readyState=1;
    sent=[];
    onSend=()=>{};
    send(data){
      const request=JSON.parse(data);
      this.sent.push(request);
      this.onSend();
      this.dispatchEvent(new MessageEvent('message',{data:JSON.stringify({id:request.id,result:{ok:true}})}));
    }
  }
  const scenarios=[
    ['stable',null,null],
    ['url-before',ws=>{ws.url=endpointHref+'/other';},/CDP socket endpoint mismatch/],
    ['closed-before',ws=>{ws.readyState=3;},/CDP connection not open/],
    ['port-before',()=>{fs.renameSync(path,old);writeFileSync(path,valid);},/DevTools port file changed during discovery/],
    ['mtime-before',()=>{fs.utimesSync(path,1,1);},/DevTools port file changed during discovery/],
    ['exit-before',(_ws,b)=>{b.exitCode=1;},/Browser exited during connection handoff/],
    ['url-after',ws=>{ws.url=endpointHref+'/other';},/CDP socket endpoint mismatch/],
    ['closed-after',ws=>{ws.readyState=3;},/CDP connection not open/],
    ['port-after',()=>{fs.renameSync(path,old);writeFileSync(path,valid);},/DevTools port file changed during discovery/],
    ['mtime-after',()=>{fs.utimesSync(path,1,1);},/DevTools port file changed during discovery/],
    ['signal-after',(_ws,b)=>{b.signalCode='SIGTERM';},/Browser exited during connection handoff/],
    ['error-after',(_ws,_b,setError)=>setError(Error('fixture browser failure')),/fixture browser failure/]
  ];
  try{
    for(const [mode,mutate,expected] of scenarios){
      writeFileSync(path,valid);
      const discovery=Object.freeze({endpointHref,portSnapshot:readDevToolsPortSnapshot(path)});
      const browser={exitCode:null,signalCode:null},ws=new FixtureSocket();
      let error=null,checks=0;
      const verifyHandoff=()=>{
        checks++;
        verifyBrowserHandoff(profile,browser,()=>error,discovery);
      };
      const change=()=>mutate(ws,browser,value=>{error=value;});
      if(mode.endsWith('-before'))change();
      if(mode.endsWith('-after'))ws.onSend=change;
      const result=sendVerifiedBrowserCommand(ws,discovery,verifyHandoff,17,'Runtime.evaluate',{expression:'1'},100);
      if(expected)await assert.rejects(result,expected,mode);
      else assert.deepEqual(await result,{ok:true});
      const sent=mode.endsWith('-before')?0:1;
      assert.equal(ws.sent.length,sent,mode+' command must not be replayed');
      assert.equal(checks,sent+1,mode+' boundary checks');
      if(sent)assert.deepEqual(ws.sent[0],{id:17,method:'Runtime.evaluate',params:{expression:'1'}});
      if(existsSync(old))rmSync(old);
    }
  }finally{rmSync(profile,{recursive:true,force:true});}
});

test('phase 369 CDP command session is single-flight and permanently halts on uncertainty',async()=>{
  const discovery=Object.freeze({endpointHref:'ws://127.0.0.1:12345/devtools/page/fixture'});
  class FixtureSocket extends EventTarget{
    url=discovery.endpointHref;
    readyState=1;
    sent=[];
    onSend=request=>this.respond(request.id);
    respond(id){this.dispatchEvent(new MessageEvent('message',{data:JSON.stringify({id,result:{ok:true}})}));}
    send(data){
      const request=JSON.parse(data);
      this.sent.push(request);
      this.onSend(request);
    }
  }
  const scenarios=[
    ['endpoint-before',ws=>{ws.url+='-changed';},/CDP socket endpoint mismatch/,0],
    ['closed-before',ws=>{ws.readyState=3;},/CDP connection not open/,0],
    ['handoff-before',(_ws,setFailure)=>setFailure(Error('fixture handoff failure')),/fixture handoff failure/,0],
    ['endpoint-after',ws=>{ws.onSend=request=>{ws.url+='-changed';ws.respond(request.id);};},/CDP socket endpoint mismatch/,1],
    ['handoff-after',(ws,setFailure)=>{ws.onSend=request=>{setFailure(Error('fixture handoff failure'));ws.respond(request.id);};},/fixture handoff failure/,1],
    ['transport-error',ws=>{ws.onSend=()=>ws.dispatchEvent(new Event('error'));},/CDP connection error/,1],
    ['transport-close',ws=>{ws.onSend=()=>ws.dispatchEvent(new Event('close'));},/CDP connection closed/,1],
    ['send-throws',ws=>{ws.onSend=()=>{throw Error('fixture send failure');};},/fixture send failure/,1],
    ['protocol-error',ws=>{ws.onSend=request=>ws.dispatchEvent(new MessageEvent('message',{data:JSON.stringify({id:request.id,error:{message:'failure'}})}));},/CDP command rejected/,1],
    ['timeout',ws=>{ws.onSend=()=>{};},/CDP timeout/,1]
  ];
  for(const [mode,configure,expected,sent] of scenarios){
    const ws=new FixtureSocket();
    let failure=null,checks=0;
    const command=createVerifiedBrowserCommandSession(ws,discovery,()=>{
      checks++;
      if(failure)throw failure;
    },30);
    configure(ws,value=>{failure=value;});
    await assert.rejects(command('Runtime.evaluate',{expression:'1'}),expected,mode);
    assert.equal(ws.sent.length,sent,mode);
    const failedChecks=checks;
    // Even complete apparent recovery must not reopen an ambiguous session.
    ws.url=discovery.endpointHref;ws.readyState=1;failure=null;ws.onSend=request=>ws.respond(request.id);
    if(sent)ws.respond(ws.sent[0].id);
    for(let i=0;i<2;i++)await assert.rejects(command('Runtime.evaluate',{expression:'2'}),/CDP session halted/,mode);
    assert.equal(ws.sent.length,sent,mode+' no new or replayed command');
    assert.equal(checks,failedChecks,mode+' no reopened verification');
  }
  const stable=new FixtureSocket(),command=createVerifiedBrowserCommandSession(stable,discovery,()=>{},100);
  assert.deepEqual(await command('Page.enable'),{ok:true});
  assert.deepEqual(await command('Runtime.evaluate',{expression:'1'}),{ok:true});
  assert.deepEqual(stable.sent.map(request=>request.id),[1,2]);
  const overlap=new FixtureSocket();overlap.onSend=()=>{};
  const overlapping=createVerifiedBrowserCommandSession(overlap,discovery,()=>{},100);
  const first=assert.rejects(overlapping('Page.enable'),/CDP session halted/);
  const second=assert.rejects(overlapping('Runtime.evaluate'),/CDP concurrent command rejected/);
  overlap.respond(1);
  await Promise.all([first,second]);
  await assert.rejects(overlapping('Page.enable'),/CDP session halted/);
  assert.deepEqual(overlap.sent.map(request=>request.id),[1]);
});
