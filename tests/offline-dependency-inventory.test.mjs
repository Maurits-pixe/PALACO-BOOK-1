import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectDependencyInventory,verifyDependencyInventory} from '../scripts/offline-dependency-inventory.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 303 pinned dependency metadata and missing provenance',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-dependency-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');
    const pkg={name:'fixture',version:'1.0.0',dependencies:{alpha:'^1.0.0'}};
    const lock={lockfileVersion:3,packages:{'':pkg,'node_modules/alpha':{version:'1.0.1',integrity:'sha512-fixture',resolved:'https://example.invalid/alpha.tgz',dependencies:{beta:'1.0.0'}},'node_modules/beta':{version:'1.0.0',hasInstallScript:true}}};
    function commit(){
      const p=JSON.stringify(pkg),l=JSON.stringify(lock);
      writeFileSync(join(root,'package.json'),p);writeFileSync(join(root,'package-lock.json'),l);
      git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
      return [root,git('rev-parse','HEAD').trim(),sha(p),sha(l)];
    }
    const args=commit(),a=collectDependencyInventory(...args);
    assert.equal(a.packageCount,2);assert.equal(a.unresolvedCount,1);assert.equal(a.installScriptCount,1);
    assert.equal(a.dependencyClosure,'UNVERIFIED');assert.equal(a.authorization,'DENY');
    assert.equal(verifyDependencyInventory(...args,a.digest).digest,a.digest);
    assert.throws(()=>verifyDependencyInventory(...args,'0'.repeat(64)),/commitment mismatch/);
    assert.throws(()=>collectDependencyInventory(...args.slice(0,3),'0'.repeat(64)),/document pin mismatch/);
    writeFileSync(join(root,'package-lock.json'),'changed working tree');
    assert.equal(collectDependencyInventory(...args).digest,a.digest);
    lock.packages['']={...pkg,dependencies:{alpha:'2.0.0'}};
    assert.throws(()=>collectDependencyInventory(...commit()),/declaration mismatch/);
    lock.packages['']=pkg;lock.packages['node_modules/../escape']={version:'1'};
    assert.throws(()=>collectDependencyInventory(...commit()),/Invalid dependency package entry/);
    delete lock.packages['node_modules/../escape'];lock.lockfileVersion=2;
    assert.throws(()=>collectDependencyInventory(...commit()),/Unsupported dependency lock schema/);
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('phase 336 pinned dependency JSON rejects ambiguous members and excessive nesting',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-dependency-json-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');
    const p='{"name":"fixture","version":"1.0.0"}';
    const l='{"lockfileVersion":3,"packages":{"":'+p+'}}';
    function inspect(pkg,lock){
      writeFileSync(join(root,'package.json'),pkg);writeFileSync(join(root,'package-lock.json'),lock);
      git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','--allow-empty','-qm','fixture');
      return collectDependencyInventory(root,git('rev-parse','HEAD').trim(),sha(pkg),sha(lock));
    }
    const add=(json,member)=>json.slice(0,-1)+','+member+'}';
    for(const bad of [
      '{"name":"wrong","name":"fixture","version":"1.0.0"}',
      '{"name":"wrong","\\u006eame":"fixture","version":"1.0.0"}',
      add(p,'"ignored":{"a":1,"a":2}'),
      add(p,'"ignored":[{"a":1,"\\u0061":2}]'),
      add(p,'"ignored":{"a\\"b":1,"a\\u0022b":2}')
    ])assert.throws(()=>inspect(bad,l),/Duplicate dependency JSON member/);
    for(const bad of [
      '{"lockfileVersion":2,"lockfileVersion":3,"packages":{"":'+p+'}}',
      '{"lockfileVersion":3,"packages":{"":'+p+',"node_modules/a":{"version":"1"},"node_modules/\\u0061":{"version":"2"}}}',
      '{"lockfileVersion":3,"packages":{},"\\u0070ackages":{"":'+p+'}}'
    ])assert.throws(()=>inspect(p,bad),/Duplicate dependency JSON member/);
    const nested=depth=>add(p,'"ignored":'+'['.repeat(depth)+'0'+']'.repeat(depth));
    assert.throws(()=>inspect(nested(128),l),/Dependency JSON nesting limit/);
    assert.equal(inspect(nested(127),l).packageCount,0);
    const valid=add(p,'"ignored":[{"a":1},{"a":2},{"a\\"b":3,"a":4},"{\\"a\\":1,\\"a\\":2}"]');
    assert.equal(inspect(valid,l).authorization,'DENY');
    assert.equal(inspect(p,l).packageCount,0);
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('phase 338 dependency flags require booleans when explicitly present',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-dependency-flags-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');
    const pkg={name:'fixture',version:'1.0.0'},p=JSON.stringify(pkg);
    const entry={version:'1.0.0',integrity:'sha512-fixture',resolved:'https://example.invalid/a.tgz'};
    function inspect(flags){
      const l=JSON.stringify({lockfileVersion:3,packages:{'':pkg,'node_modules/a':{...entry,...flags}}});
      writeFileSync(join(root,'package.json'),p);writeFileSync(join(root,'package-lock.json'),l);
      git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','--allow-empty','-qm','fixture');
      return collectDependencyInventory(root,git('rev-parse','HEAD').trim(),sha(p),sha(l));
    }
    for(const flag of ['link','optional','hasInstallScript']){
      for(const value of [null,0,1,'true','false',[],{}])
        assert.throws(()=>inspect({[flag]:value}),{message:'Invalid dependency boolean flag: '+flag});
    }
    const row=report=>JSON.parse(report.encoded)[5][0].slice(4,7);
    const omitted=inspect({});
    assert.deepEqual(row(omitted),[false,false,false]);
    assert.deepEqual(row(inspect({link:false,optional:false,hasInstallScript:false})),[false,false,false]);
    const enabled=inspect({link:true,optional:true,hasInstallScript:true});
    assert.deepEqual(row(enabled),[true,true,true]);
    assert.equal(enabled.unresolvedCount,1);
    assert.equal(enabled.installScriptCount,1);
    assert.equal(enabled.authorization,'DENY');
  }finally{rmSync(root,{recursive:true,force:true});}
});

test('phase 339 lock paths require complete package hops and scoped members',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-dependency-paths-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');
    const pkg={name:'fixture',version:'1.0.0'},p=JSON.stringify(pkg);
    const entry={version:'1.0.0',integrity:'sha512-fixture',resolved:'https://example.invalid/a.tgz'};
    function inspect(paths){
      const packages={'':pkg,...Object.fromEntries(paths.map(path=>[path,entry]))};
      const l=JSON.stringify({lockfileVersion:3,packages});
      writeFileSync(join(root,'package.json'),p);writeFileSync(join(root,'package-lock.json'),l);
      git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','--allow-empty','-qm','fixture');
      return collectDependencyInventory(root,git('rev-parse','HEAD').trim(),sha(p),sha(l));
    }
    for(const path of ['node_modules','node_modules/','node_modules/@scope','node_modules/@scope/',
      'node_modules/@/a','node_modules/@./a','node_modules/@../a','node_modules/a/b',
      'node_modules/a/node_modules','node_modules/a/node_modules/@scope','node_modules/a/@scope/b',
      'node_modules/@scope/@member','node_modules/a@b','node_modules//a',
      'node_modules/a/node_modules/../b','node_modules/'+ 'a'.repeat(1024)])
      assert.throws(()=>inspect([path]),/Invalid dependency package entry/,path);
    const valid=['node_modules/a','node_modules/@scope/b','node_modules/a/node_modules/c',
      'node_modules/@scope/b/node_modules/@other/d','node_modules/Legacy.Name'];
    const report=inspect(valid);
    assert.deepEqual(JSON.parse(report.encoded)[5].map(row=>row[0]),[...valid].sort());
    assert.equal(report.packageCount,valid.length);
    assert.equal(report.authorization,'DENY');
  }finally{rmSync(root,{recursive:true,force:true});}
});
