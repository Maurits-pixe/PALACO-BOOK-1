import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,readdirSync,chmodSync,rmSync,symlinkSync} from 'node:fs';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectDependencyInventory} from '../scripts/offline-dependency-inventory.mjs';
import {verifyOfflineDependencyPackages,validateOfflinePackageSource} from '../scripts/offline-dependency-package-verification.mjs';
import {inspectVerifiedPackageArchive} from '../scripts/verified-package-archive-contents.mjs';
import {measureBuildToolchain} from '../scripts/measured-build-toolchain.mjs';
import {planOfflineDependencyStaging,stageOfflineDependencyEnvironment} from '../scripts/controlled-offline-dependency-staging.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
function entry(name,body){
  const data=Buffer.from(body),h=Buffer.alloc(512);
  h.write(name,0,100,'ascii');
  function oct(n,offset,len){h.write(n.toString(8).padStart(len-1,'0')+'\0',offset,len,'ascii');}
  oct(0o644,100,8);oct(0,108,8);oct(0,116,8);oct(data.length,124,12);oct(0,136,12);
  h.fill(32,148,156);h.write('0',156,1);h.write('ustar\0',257,6);h.write('00',263,2);
  h.write(h.reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148,8);
  return Buffer.concat([h,data,Buffer.alloc((512-data.length%512)%512)]);
}
test('phase 325 exact lock path and content commitment planning',()=>{
  const integrity='sha512-'+Buffer.alloc(64,7).toString('base64'),pin='a'.repeat(64);
  const row=path=>[path,'1.0.0',integrity,'https://example.invalid/a.tgz',true,false,false,[]];
  const paths=['node_modules/@scope/a','node_modules/a/node_modules/b'];
  const plan=planOfflineDependencyStaging(paths.map(row),paths.map(p=>[p,pin]));
  assert.deepEqual(plan.map(r=>r[1]),['@scope/a','b']);
  for(const p of ['node_modules/../x','node_modules/a/b','node_modules/CON','node_modules/@scope','node_modules//a'])
    assert.throws(()=>planOfflineDependencyStaging([row(p)],[[p,pin]]),/Invalid lock package/);
  assert.throws(()=>planOfflineDependencyStaging([row(paths[0])],[[paths[1],pin]]),/Unsupported offline staging lock entry/);
  assert.throws(()=>planOfflineDependencyStaging([row(paths[0]),row(paths[0])],[[paths[0],pin],[paths[0],pin]]),/Duplicate staging content pin/);
});
test('phase 326 scoped lock paths require an explicit nonempty member',()=>{
  const integrity='sha512-'+Buffer.alloc(64,7).toString('base64'),pin='a'.repeat(64);
  const plan=path=>planOfflineDependencyStaging([[path,'1.0.0',integrity,'https://example.invalid/a.tgz',false,false,false,[]]],[[path,pin]]);
  for(const path of ['node_modules/@scope','node_modules/@scope/','node_modules/a/node_modules/@scope','node_modules/a/node_modules/@scope/']){
    assert.throws(()=>plan(path),/Invalid lock package name/,path);
  }
  assert.equal(plan('node_modules/@scope/undefined')[0][1],'@scope/undefined');
  assert.equal(plan('node_modules/a/node_modules/@scope/b')[0][1],'@scope/b');
});
test('phase 327 staging rejects unsafe tool inventories before filesystem access',()=>{
  const pin='a'.repeat(64),args=Array(6).fill('not-an-existing-path');
  const stage=tools=>stageOfflineDependencyEnvironment(args,pin,[],tools,pin,'not-an-absolute-path');
  let traps=0;
  const proxy=new Proxy([],{
    get(){traps++;throw Error('unexpected get');},
    ownKeys(){traps++;throw Error('unexpected ownKeys');},
    getOwnPropertyDescriptor(){traps++;throw Error('unexpected descriptor');}
  });
  const revoked=Proxy.revocable([],{});revoked.revoke();
  for(const tools of [proxy,revoked.proxy,null,{},'tools',Array(4),Array(65),Array(1000000)])
    assert.throws(()=>stage(tools),/Invalid staging toolchain inventory/);
  assert.equal(traps,0);
  let getterCalls=0;
  const accessorRows=Array.from({length:5},()=>Array(6).fill('x'));
  Object.defineProperty(accessorRows,'0',{get(){getterCalls++;return [];},configurable:true,enumerable:true});
  assert.throws(()=>stage(accessorRows),/Invalid offline staging entry/);
  assert.equal(getterCalls,0);
  for(const count of [5,64])
    assert.throws(()=>stage(Array.from({length:count},()=>Array(6).fill('x'))),/Invalid staging output parent/);
});
test('phase 328 content commitments are bounded and captured before filesystem inspection',()=>{
  const pin='a'.repeat(64),path='node_modules/a';
  const tools=Array.from({length:5},()=>Array(6).fill('x'));
  const stage=(pins,reportPin=pin)=>stageOfflineDependencyEnvironment(Array(6).fill('not-an-existing-path'),reportPin,pins,tools,pin,'/nonexistent-palaco-phase-328');
  let traps=0;
  const proxy=new Proxy([],{get(){traps++;throw Error('unexpected get');},ownKeys(){traps++;throw Error('unexpected ownKeys');}});
  const revoked=Proxy.revocable([],{});revoked.revoke();
  for(const pins of [proxy,revoked.proxy,null,{},[],Array(1025)])
    assert.throws(()=>stage(pins),/Invalid offline staging content inventory/);
  assert.equal(traps,0);
  let getters=0;
  const row=[path,pin];
  Object.defineProperty(row,'1',{get(){getters++;return pin;},enumerable:true});
  assert.throws(()=>stage([row]),/Invalid offline staging entry/);
  assert.equal(getters,0);
  assert.throws(()=>stage([[path,pin],[path,pin]]),/Duplicate staging content pin/);
  assert.throws(()=>stage([['node_modules/@scope',pin]]),/Invalid lock package name/);
  for(const bad of ['a'.repeat(63)+'\n','a'.repeat(63)+'\r','A'.repeat(64)]){
    assert.throws(()=>stage([[path,bad]]),/Invalid offline staging pin/);
    assert.throws(()=>stage([[path,pin]],bad),/Invalid offline staging pin/);
  }
  assert.throws(()=>stage([[path,pin]]),{code:'ENOENT'});
});
test('phase 329 planning and cache verification share strict package source policy',()=>{
  const integrity='sha512-'+Buffer.alloc(64,7).toString('base64'),pin='a'.repeat(64),path='node_modules/a';
  const plan=resolved=>planOfflineDependencyStaging([[path,'1.0.0',integrity,resolved,false,false,false,[]]],[[path,pin]]);
  for(const source of [null,{},'http://example.invalid/a.tgz','https://','https://u:p@example.invalid/a.tgz',
    'https://example.invalid/a.zip','https://example.invalid/a.tgz?','https://example.invalid/a.tgz#',
    'https://example.invalid/a.tgz?x=1','https://example.invalid/a.tgz#part',
    'https://example.invalid/a.tgz\n','https://example.invalid/a.\ttgz','https://example.invalid/a b.tgz',
    'https://example.invalid\\a.tgz','https://example.invalid/'+ 'a'.repeat(2048)+'.tgz']){
    assert.throws(()=>validateOfflinePackageSource(source),/Unsupported package source/);
    assert.throws(()=>plan(source),/Unsupported package source/);
  }
  for(const source of ['https://example.invalid/a.tgz','https://registry.npmjs.org/@scope/a/-/a-1.0.0.tgz']){
    assert.doesNotThrow(()=>validateOfflinePackageSource(source));
    assert.equal(plan(source)[0][0],path);
  }
});
test('phase 340 raw HTTPS authority must not rely on URL normalization',()=>{
  const integrity='sha512-'+Buffer.alloc(64,7).toString('base64'),pin='a'.repeat(64),path='node_modules/a';
  const plan=resolved=>planOfflineDependencyStaging([[path,'1.0.0',integrity,resolved,false,false,false,[]]],[[path,pin]]);
  for(const source of [
    'https://@example.invalid/a.tgz','https://:@example.invalid/a.tgz',
    'https:///example.invalid/a.tgz','https:////example.invalid/a.tgz',
    'https://%65xample.invalid/a.tgz','https://example%2einvalid/a.tgz',
    'https://example.invalid:/a.tgz','https://[::1]:/a.tgz',
    'https://example.invalid','https://example.invalid.tgz'
  ]){
    assert.throws(()=>validateOfflinePackageSource(source),/Unsupported package source/,source);
    assert.throws(()=>plan(source),/Unsupported package source/,source);
  }
  for(const source of [
    'https://example.invalid/a.tgz','https://example.invalid:8443/a.tgz',
    'https://[::1]:8443/a.tgz','https://registry.npmjs.org/@scope/a/-/a-1.0.0.tgz',
    'https://registry.npmjs.org/%40scope/a/-/a-1.0.0.tgz'
  ]){
    assert.doesNotThrow(()=>validateOfflinePackageSource(source),source);
    assert.equal(plan(source)[0][0],path);
  }
});
test('phase 341 raw HTTPS archive path segments reject ambiguous normalization',()=>{
  const integrity='sha512-'+Buffer.alloc(64,7).toString('base64'),pin='a'.repeat(64),path='node_modules/a';
  const plan=resolved=>planOfflineDependencyStaging([[path,'1.0.0',integrity,resolved,false,false,false,[]]],[[path,pin]]);
  for(const suffix of [
    './a.tgz','x/../a.tgz','%2e/a.tgz','x/.%2E/a.tgz','x/%2e%2e/a.tgz',
    'x//a.tgz','x%2fa.tgz','x%5Ca.tgz','%252e%252e/a.tgz',
    'a%00.tgz','a%20.tgz','a%7f.tgz','a%3f.tgz','a%23.tgz','a%zz.tgz','a%.tgz','%C0%AFa.tgz'
  ]){
    const source='https://example.invalid/'+suffix;
    assert.throws(()=>validateOfflinePackageSource(source),/Unsupported package source/,source);
    assert.throws(()=>plan(source),/Unsupported package source/,source);
  }
  for(const suffix of ['a.tgz','@scope/a/-/a-1.0.0.tgz','%40scope/a/-/a-1.0.0.tgz',
    'x/a.b-1.0.tgz','x/a%2eb.tgz']){
    const source='https://example.invalid/'+suffix;
    assert.doesNotThrow(()=>validateOfflinePackageSource(source),source);
    assert.equal(plan(source)[0][0],path);
  }
});
test('phase 325 original Git lock, cache, archive and tool measurements produce separate private trees',{skip:process.platform!=='linux'||!['x64','arm64'].includes(process.arch)},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-dependency-stage-'));
  try{
    const repo=join(root,'repo'),cache=join(root,'cache'),out=join(root,'out'),toolDir=join(root,'tools');
    for(const dir of [repo,cache,out,toolDir])mkdirSync(dir,{mode:0o700});
    const manifest=JSON.stringify({name:'fixture',version:'1.0.0',scripts:{install:'exit 1'}});
    const bytes=gzipSync(Buffer.concat([entry('package/package.json',manifest),entry('package/index.js','export {};'),Buffer.alloc(1024)]));
    const hash=createHash('sha512').update(bytes).digest(),pin=hash.toString('hex');
    writeFileSync(join(cache,pin+'.tgz'),bytes);
    const pkg={name:'root',version:'1.0.0',dependencies:{fixture:'1.0.0'}},path='node_modules/fixture';
    const lock={name:pkg.name,version:pkg.version,lockfileVersion:3,packages:{'':pkg,[path]:{version:'1.0.0',integrity:'sha512-'+hash.toString('base64'),resolved:'https://example.invalid/fixture.tgz',hasInstallScript:true}}};
    const p=JSON.stringify(pkg),l=JSON.stringify(lock);
    writeFileSync(join(repo,'package.json'),p);writeFileSync(join(repo,'package-lock.json'),l);
    const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
    git('init','-q');git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git('rev-parse','HEAD').trim(),dep=collectDependencyInventory(repo,commit,sha(p),sha(l));
    const args=[repo,commit,sha(p),sha(l),dep.digest,cache],report=verifyOfflineDependencyPackages(...args);
    const contents=inspectVerifiedPackageArchive(bytes,pin,'fixture','1.0.0');
    const tools=['NODE','NPM','TYPESCRIPT','NEXT','NATIVE_COMPILER'].map(id=>{
      const file=join(toolDir,id),executable=['NODE','NATIVE_COMPILER'].includes(id);
      writeFileSync(file,id);chmodSync(file,executable?0o755:0o644);
      return [id,file,'1.0.0',Buffer.byteLength(id),sha(id),executable];
    });
    const toolPin=measureBuildToolchain(tools).digest;
    const stage=(content=contents.digest)=>stageOfflineDependencyEnvironment(args,report.digest,[[path,content]],tools,toolPin,out);
    // Phase 353: invalid lock-bound plans must not open toolchain or cache payloads.
    const realPreflightOpen=fs.openSync;
    const payloadPaths=new Set([join(cache,pin+'.tgz'),...tools.map(row=>row[1])]);
    let payloadOpens=0;
    fs.openSync=function(file,...options){
      if(payloadPaths.has(file))payloadOpens++;
      return realPreflightOpen(file,...options);
    };
    syncBuiltinESMExports();
    try{
      const stageWithPins=pins=>stageOfflineDependencyEnvironment(args,report.digest,pins,tools,toolPin,out);
      assert.throws(()=>stageWithPins([['node_modules/other',contents.digest]]),/Unsupported offline staging lock entry/);
      assert.throws(()=>stageWithPins([[path,contents.digest],['node_modules/other',contents.digest]]),/Invalid offline staging inventory/);
      assert.equal(payloadOpens,0);
      assert.deepEqual(readdirSync(out),[]);
      assert.throws(()=>stage('0'.repeat(64)),/Staging content commitment mismatch/);
      assert.ok(payloadOpens>0);
    }finally{fs.openSync=realPreflightOpen;syncBuiltinESMExports();}
    assert.equal(readdirSync(out).length,0);
    // Phase 342: aliases and overlapping output roots are rejected before writes.
    const alias=join(root,'out-alias'),ancestor=join(root,'ancestor-alias');
    symlinkSync(out,alias,'dir');symlinkSync(root,ancestor,'dir');
    const stageAt=parent=>stageOfflineDependencyEnvironment(args,report.digest,[[path,contents.digest]],tools,toolPin,parent);
    assert.throws(()=>stageAt(alias),/Unsafe staging output parent/);
    for(const parent of [alias+'/',ancestor+'/out',out+'/',out+'/../out',out+'/.'])
      assert.throws(()=>stageAt(parent),/Noncanonical staging output parent/,parent);
    for(const parent of [root,repo,cache])
      assert.throws(()=>stageAt(parent),/Staging output overlaps inputs/,parent);
    assert.equal(readdirSync(out).length,0);
    rmSync(alias);rmSync(ancestor);
    // A real mode change during staging-root creation must block publication.
    const changed=join(root,'changed-output');mkdirSync(changed,{mode:0o700});
    const realMkdtemp=fs.mkdtempSync;
    let created;
    fs.mkdtempSync=function(prefix,...options){
      const directory=realMkdtemp(prefix,...options);
      if(prefix===join(changed,'palaco-dependency-review-')){
        created=directory;chmodSync(changed,0o750);
      }
      return directory;
    };
    syncBuiltinESMExports();
    try{
      assert.throws(()=>stageAt(changed),/Staging output parent changed/);
      assert.ok(created);assert.deepEqual(readdirSync(created),[]);
    }finally{fs.mkdtempSync=realMkdtemp;syncBuiltinESMExports();chmodSync(changed,0o700);}
    // Phase 343: bind the newly created private root, not just its parent.
    const realOpen=fs.openSync;
    function rootMutation(kind,diagnostic,expectedPackageRoots){
      let stagingRoot,packageRoot,packageRoots=0,mutated=false;
      fs.mkdtempSync=function(prefix,...options){
        const directory=realMkdtemp(prefix,...options);
        if(prefix===join(out,'palaco-dependency-review-')){
          stagingRoot=directory;
          if(kind==='unsafe-initial-mode')chmodSync(stagingRoot,0o750);
        }else if(stagingRoot&&prefix===join(stagingRoot,'palaco-package-review-')){
          packageRoots++;packageRoot=directory;
          if(kind==='during-extraction')chmodSync(stagingRoot,0o750);
        }
        return directory;
      };
      fs.openSync=function(file,...options){
        if(stagingRoot&&!mutated&&file===join(cache,pin+'.tgz')&&
          typeof options[0]==='number'&&(options[0]&fs.constants.O_NOFOLLOW)!==0){
          if(kind==='before-extraction')chmodSync(stagingRoot,0o750);
          if(kind==='replace-root'){
            fs.renameSync(stagingRoot,stagingRoot+'-original');
            mkdirSync(stagingRoot,{mode:0o700});
          }
          mutated=true;
        }
        return realOpen(file,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(()=>stage(),diagnostic);
        assert.ok(stagingRoot);
        assert.equal(packageRoots,expectedPackageRoots);
        if(expectedPackageRoots===0)assert.deepEqual(readdirSync(stagingRoot),[]);
        if(kind==='during-extraction'){
          // Phase 349 detects the changed parent immediately after mkdtemp,
          // before any package directory or payload has been written.
          assert.ok(packageRoot);
          assert.deepEqual(readdirSync(packageRoot),[]);
        }
      }finally{
        fs.mkdtempSync=realMkdtemp;fs.openSync=realOpen;syncBuiltinESMExports();
        if(stagingRoot){
          rmSync(stagingRoot,{recursive:true,force:true});
          rmSync(stagingRoot+'-original',{recursive:true,force:true});
        }
      }
    }
    rootMutation('unsafe-initial-mode',/Unsafe dependency staging root/,0);
    rootMutation('before-extraction',/Dependency staging root changed/,0);
    rootMutation('replace-root',/Dependency staging root changed/,0);
    rootMutation('during-extraction',/Package staging write ancestor changed/,1);
    assert.deepEqual(readdirSync(out),[]);
    // Phase 352: exercise the exact archive read after staging root creation.
    // The test forces real partial reads and a late metadata change.
    const archivePath=join(cache,pin+'.tgz'),realRead=fs.readSync,realFstat=fs.fstatSync,realClose=fs.closeSync;
    const archiveMode=fs.lstatSync(archivePath).mode&0o777;
    function observeArchiveRead(kind){
      let stagingRoot,descriptor,stats=0,reads=0,closes=0,changed=false;
      fs.mkdtempSync=function(prefix,...options){
        const directory=realMkdtemp(prefix,...options);
        if(prefix===join(out,'palaco-dependency-review-'))stagingRoot=directory;
        return directory;
      };
      fs.openSync=function(file,...options){
        const fd=realOpen(file,...options);
        if(stagingRoot&&file===archivePath&&descriptor===undefined&&closes===0)descriptor=fd;
        return fd;
      };
      fs.fstatSync=function(fd,...options){
        if(fd===descriptor)stats++;
        return realFstat(fd,...options);
      };
      fs.readSync=function(fd,buffer,offset,length,position){
        if(fd!==descriptor)return realRead(fd,buffer,offset,length,position);
        reads++;assert.ok(length<=65536);
        const got=realRead(fd,buffer,offset,Math.min(length,7),position);
        if(got===0&&kind==='mode'){
          chmodSync(archivePath,archiveMode^0o100);changed=true;
        }
        return got;
      };
      fs.closeSync=function(fd){
        if(fd===descriptor){closes++;descriptor=undefined;}
        return realClose(fd);
      };
      syncBuiltinESMExports();
      try{
        if(kind==='mode'){
          assert.throws(()=>stage(),/Staging archive changed/);
          assert.equal(changed,true);
          assert.deepEqual(readdirSync(stagingRoot),[]);
        }else{
          const result=stage();
          assert.equal(readFileSync(join(result.locations[0][1],'package/index.js'),'utf8'),'export {};');
        }
        assert.equal(stats,2);assert.equal(closes,1);assert.ok(reads>2);
      }finally{
        fs.mkdtempSync=realMkdtemp;fs.openSync=realOpen;fs.readSync=realRead;
        fs.fstatSync=realFstat;fs.closeSync=realClose;syncBuiltinESMExports();
        chmodSync(archivePath,archiveMode);
        if(stagingRoot)rmSync(stagingRoot,{recursive:true,force:true});
      }
    }
    observeArchiveRead('partial');observeArchiveRead('mode');
    assert.deepEqual(readdirSync(out),[]);
    const a=stage(),b=stage();
    assert.equal(a.digest,b.digest);assert.notEqual(a.directory,b.directory);
    assert.equal(a.packageCount,1);assert.equal(a.installScriptCount,1);
    assert.equal(a.installation,'NOT_PERFORMED');assert.equal(a.lifecycleExecution,'NOT_PERFORMED');assert.equal(a.authorization,'DENY');
    assert.equal(readFileSync(join(a.locations[0][1],'package/index.js'),'utf8'),'export {};');
    assert.equal(readFileSync(join(a.locations[0][1],'package/package.json'),'utf8'),manifest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
