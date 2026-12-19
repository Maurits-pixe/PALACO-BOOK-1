import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gzipSync} from 'node:zlib';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync,linkSync} from 'node:fs';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectDependencyInventory} from '../scripts/offline-dependency-inventory.mjs';
import {verifyOfflineDependencyPackages} from '../scripts/offline-dependency-package-verification.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 314 pinned compressed bytes, deduplication and exact cache inventory',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-package-cache-')),repo=join(root,'repo'),cache=join(root,'cache');
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    mkdirSync(repo);mkdirSync(cache);git('init','-q');
    // Synthetic compressed bytes: this test deliberately does not claim valid tar content.
    const bytes=gzipSync(Buffer.alloc(140000,0x61),{level:0}),hash=createHash('sha512').update(bytes).digest();
    const integrity='sha512-'+hash.toString('base64'),name=hash.toString('hex')+'.tgz',file=join(cache,name);
    const pkg={name:'fixture',version:'1.0.0',dependencies:{a:'1.0.0'}},p=JSON.stringify(pkg);
    const entry={version:'1.0.0',integrity,resolved:'https://registry.npmjs.org/a/-/a-1.0.0.tgz',hasInstallScript:true};
    function fixture(overrides={}){
      const lock=JSON.stringify({lockfileVersion:3,packages:{'':pkg,'node_modules/a':{...entry,...overrides},'node_modules/b':entry}});
      writeFileSync(join(repo,'package.json'),p);writeFileSync(join(repo,'package-lock.json'),lock);
      git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
      const commit=git('rev-parse','HEAD').trim(),dep=collectDependencyInventory(repo,commit,sha(p),sha(lock));
      return [repo,commit,sha(p),sha(lock),dep.digest,cache];
    }
    const args=fixture();writeFileSync(file,bytes);
    const check=()=>verifyOfflineDependencyPackages(...args),report=check();
    assert.equal(report.packageCount,2);assert.equal(report.archiveCount,1);
    assert.equal(report.totalBytes,bytes.length);assert.equal(report.archiveContents,'NOT_VALIDATED');
    assert.equal(report.lifecycleExecution,'NOT_PERFORMED');assert.equal(report.authorization,'DENY');
    assert.equal(check().digest,report.digest);
    // Phase 332: exercise real multi-chunk reads and a split gzip header.
    assert.ok(bytes.length>2*64*1024);
    assert.deepEqual(JSON.parse(report.encoded)[3][0].slice(0,3),
      [hash.toString('hex'),bytes.length,sha(bytes)]);
    const realRead=fs.readSync,realFstat=fs.fstatSync,archiveStat=fs.statSync(file);
    function withArchiveReads(intercept,run){
      fs.readSync=function(fd,buffer,offset,length,position){
        const stat=realFstat(fd);
        if(stat.dev===archiveStat.dev&&stat.ino===archiveStat.ino){
          return intercept(fd,buffer,offset,length,position);
        }
        return realRead(fd,buffer,offset,length,position);
      };
      syncBuiltinESMExports();
      try{return run();}finally{fs.readSync=realRead;syncBuiltinESMExports();}
    }
    let shortReads=0,maxBuffer=0;
    withArchiveReads((fd,buffer,offset,length,position)=>{
      maxBuffer=Math.max(maxBuffer,buffer.length);
      const cap=shortReads++%5===0?1:8191;
      return realRead(fd,buffer,offset,Math.min(length,cap),position);
    },()=>assert.equal(check().digest,report.digest));
    assert.ok(shortReads>4);
    assert.ok(maxBuffer<=64*1024);
    withArchiveReads(()=>0,()=>assert.throws(check,/Package archive changed/));
    withArchiveReads((fd,buffer,offset,length,position)=>{
      const got=realRead(fd,buffer,offset,length,position);
      return got===0?1:got;
    },()=>assert.throws(check,/Package archive changed/));
    assert.equal(check().digest,report.digest);
    // Phase 330: reject aliases even when they resolve to the original valid bytes.
    const cacheAlias=join(root,'cache-alias'),parentAlias=join(root,'parent-alias');
    symlinkSync(cache,cacheAlias,'dir');symlinkSync(root,parentAlias,'dir');
    const withCache=directory=>verifyOfflineDependencyPackages(...args.slice(0,5),directory);
    assert.throws(()=>withCache(cacheAlias),/Invalid package cache directory/);
    for(const alias of [join(parentAlias,'cache'),cache+'/',cache+'/../cache',cache+'/.'])
      assert.throws(()=>withCache(alias),/Noncanonical package cache directory/);
    assert.equal(withCache(cache).digest,report.digest);
    rmSync(cacheAlias);rmSync(parentAlias);
    // Phase 331: mutate real metadata without altering bytes or the directory.
    // Patch only the named archive lstat, then restore the builtin in finally.
    const realLstat=fs.lstatSync,mode=realLstat(file).mode&0o777;
    const realArchiveOpen=fs.openSync;
    function changeModeAt(call,diagnostic,expectedOpens){
      let reads=0,opens=0;
      fs.openSync=function(path,...options){
        if(path===file&&typeof options[0]==='number'&&(options[0]&fs.constants.O_NOFOLLOW)!==0)opens++;
        return realArchiveOpen(path,...options);
      };
      fs.lstatSync=function(path,...options){
        if(path===file&&++reads===call)fs.chmodSync(file,mode^0o100);
        return realLstat(path,...options);
      };
      syncBuiltinESMExports();
      try{
        assert.throws(check,diagnostic);
        assert.equal(reads,call);
        assert.equal(opens,expectedOpens);
      }finally{
        fs.lstatSync=realLstat;fs.openSync=realArchiveOpen;
        syncBuiltinESMExports();fs.chmodSync(file,mode);
      }
    }
    // Phase 335: a changed second preflight must not open the archive again.
    changeModeAt(3,/Package archive identity changed between passes/,1);
    // A later mutation still fails even after the second payload read.
    changeModeAt(4,/Package archive changed/,2);
    changeModeAt(5,/Package archive identity changed after verification/,2);
    // Independent stable runs remain portable even with different local modes.
    fs.chmodSync(file,mode^0o100);
    assert.equal(check().digest,report.digest);
    fs.chmodSync(file,mode);
    assert.equal(check().digest,report.digest);
    assert.throws(()=>verifyOfflineDependencyPackages(...args.map((v,i)=>i===4?'0'.repeat(64):v)),/inventory commitment mismatch/);
    const corrupt=Buffer.from(bytes);corrupt[corrupt.length-1]^=1;writeFileSync(file,corrupt);
    assert.throws(check,/archive integrity mismatch/);
    writeFileSync(file,bytes);writeFileSync(join(cache,'extra.tgz'),bytes);
    assert.throws(check,/cache inventory mismatch/);rmSync(join(cache,'extra.tgz'));
    // Phase 333: bounded directory enumeration and handle closure on all exits.
    const realOpenDir=fs.opendirSync;
    function observeDirectoryReads(intercept,run){
      let reads=0,opens=0,closes=0;
      fs.opendirSync=function(path,options){
        const dir=realOpenDir(path,options);
        if(path!==cache)return dir;
        opens++;assert.equal(options.bufferSize,32);
        return {
          readSync(){reads++;return intercept(dir);},
          closeSync(){closes++;dir.closeSync();}
        };
      };
      syncBuiltinESMExports();
      try{run();return {reads,opens,closes};}
      finally{fs.opendirSync=realOpenDir;syncBuiltinESMExports();}
    }
    const stable=observeDirectoryReads(dir=>dir.readSync(),()=>assert.equal(check().digest,report.digest));
    assert.deepEqual(stable,{reads:4,opens:2,closes:2});
    const extras=Array.from({length:128},(_,i)=>join(cache,'extra-'+i+'.tgz'));
    for(const extra of extras)writeFileSync(extra,bytes.subarray(0,1));
    try{
      const rejected=observeDirectoryReads(dir=>dir.readSync(),()=>assert.throws(check,/cache inventory mismatch/));
      assert.ok(rejected.reads<=2);assert.equal(rejected.opens,1);assert.equal(rejected.closes,1);
    }finally{for(const extra of extras)rmSync(extra);}
    let first;
    const duplicate=observeDirectoryReads(dir=>first??(first=dir.readSync()),()=>assert.throws(check,/cache inventory mismatch/));
    assert.deepEqual(duplicate,{reads:2,opens:1,closes:1});
    const failed=observeDirectoryReads(()=>{throw Error('fixture directory read failure');},()=>assert.throws(check,/fixture directory read failure/));
    assert.deepEqual(failed,{reads:1,opens:1,closes:1});
    assert.equal(check().digest,report.digest);
    rmSync(file);assert.throws(check,/cache inventory mismatch/);
    const outside=join(root,'outside');writeFileSync(outside,bytes);symlinkSync(outside,file);
    assert.throws(check,/archive size or type/);rmSync(file);linkSync(outside,file);
    assert.throws(check,/archive size or type/);rmSync(file);writeFileSync(file,bytes);
    assert.throws(()=>verifyOfflineDependencyPackages(...fixture({integrity:'sha1-AAAA'})),/Unsupported package integrity/);
    assert.throws(()=>verifyOfflineDependencyPackages(...fixture({resolved:'http://example.invalid/a.tgz'})),/Unsupported offline package entry/);
    assert.throws(()=>verifyOfflineDependencyPackages(...fixture({resolved:'https://example.invalid/a.tgz?token=x'})),/Unsupported package source/);
    // Phase 340: authentic pinned Git metadata still cannot authorize an
    // ambiguous raw HTTPS authority, even when the cached bytes are valid.
    for(const resolved of ['https://@example.invalid/a.tgz','https:///example.invalid/a.tgz',
      'https://%65xample.invalid/a.tgz','https://example.invalid:/a.tgz'])
      assert.throws(()=>verifyOfflineDependencyPackages(...fixture({resolved})),/Unsupported package source/);
    // Phase 341: reject path ambiguity in authentic lock objects as well.
    for(const resolved of ['https://example.invalid/x/../a.tgz','https://example.invalid/%2e/a.tgz',
      'https://example.invalid/x%2fa.tgz','https://example.invalid/%252e/a.tgz'])
      assert.throws(()=>verifyOfflineDependencyPackages(...fixture({resolved})),/Unsupported package source/);
    assert.throws(()=>verifyOfflineDependencyPackages(...fixture({link:true})),/Unsupported offline package entry/);
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('phase 334 aggregate cache preflight rejects oversized inventory before opening archives',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-cache-budget-')),repo=join(root,'repo'),cache=join(root,'cache');
  try{
    mkdirSync(repo);mkdirSync(cache);
    const git=(...args)=>execFileSync('/usr/bin/git',['-C',repo,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
    git('init','-q');
    const pkg={name:'fixture',version:'1.0.0'},packages={'':pkg},files=[];
    for(let i=0;i<9;i++){
      const raw=Buffer.alloc(64,i+1),path='node_modules/p'+i;
      packages[path]={version:'1.0.0',integrity:'sha512-'+raw.toString('base64'),resolved:'https://example.invalid/p'+i+'.tgz'};
      const file=join(cache,raw.toString('hex')+'.tgz');files.push(file);
      // Sparse test fixtures: sizes are real; payload integrity is deliberately
      // not claimed, since the preflight must reject before any file is opened.
      writeFileSync(file,Buffer.alloc(0));fs.truncateSync(file,64*1024*1024);
    }
    const p=JSON.stringify(pkg),l=JSON.stringify({lockfileVersion:3,packages});
    writeFileSync(join(repo,'package.json'),p);writeFileSync(join(repo,'package-lock.json'),l);
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git('rev-parse','HEAD').trim(),dep=collectDependencyInventory(repo,commit,sha(p),sha(l));
    const check=()=>verifyOfflineDependencyPackages(repo,commit,sha(p),sha(l),dep.digest,cache);
    const realOpen=fs.openSync;let archiveOpens=0;
    fs.openSync=function(path,...args){
      if(files.includes(path)&&typeof args[0]==='number'&&(args[0]&fs.constants.O_NOFOLLOW)!==0){archiveOpens++;throw Error('unexpected archive open');}
      return realOpen(path,...args);
    };
    syncBuiltinESMExports();
    try{
      assert.throws(check,/Package cache aggregate byte budget exceeded/);
      assert.equal(archiveOpens,0);
      fs.truncateSync(files[0],64*1024*1024+1);
      assert.throws(check,/Invalid package archive size or type/);
      assert.equal(archiveOpens,0);
      fs.truncateSync(files[0],0);
      assert.throws(check,/Invalid package archive size or type/);
      assert.equal(archiveOpens,0);
      rmSync(files[0]);mkdirSync(files[0]);
      assert.throws(check,/Invalid package archive size or type/);
      assert.equal(archiveOpens,0);
    }finally{fs.openSync=realOpen;syncBuiltinESMExports();}
  }finally{rmSync(root,{recursive:true,force:true});}
});
