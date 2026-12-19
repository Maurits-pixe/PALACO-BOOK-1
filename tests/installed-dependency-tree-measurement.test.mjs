import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync,linkSync,chmodSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectApplicationSourceInventory} from '../scripts/application-source-inventory.mjs';
import {measureInstalledDependencyTree,verifyInstalledDependencyTree} from '../scripts/installed-dependency-tree-measurement.mjs';
import {runDualApplicationBuild} from '../scripts/actual-dual-application-build.mjs';
test('phase 326.3 strict installed trees and original build boundary checks',{skip:process.platform!=='linux'},async()=>{
  const base=mkdtempSync(join(tmpdir(),'palaco-installed-tree-')),pkg='a'.repeat(64),tool='b'.repeat(64);
  try{
    const repo=join(base,'source');mkdirSync(repo);writeFileSync(join(repo,'input.txt'),'demo');
    const git=(dir,...args)=>execFileSync('/usr/bin/git',['-C',dir,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
    git(repo,'init','-q');git(repo,'add','.');git(repo,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git(repo,'rev-parse','HEAD').trim(),source=collectApplicationSourceInventory(repo,commit);
    const code="const fs=require('node:fs');fs.mkdirSync('.next');fs.writeFileSync('.next/result','demo');";
    function workspace(name,cli=code){
      const dir=join(base,name);git(base,'clone','-q','--no-hardlinks',repo,dir);
      mkdirSync(join(dir,'node_modules/next/dist/bin'),{recursive:true});
      writeFileSync(join(dir,'node_modules/next/dist/bin/next'),cli);return dir;
    }
    const a=workspace('a'),b=workspace('b'),modules=join(a,'node_modules'),file=join(modules,'next/dist/bin/next');
    const report=measureInstalledDependencyTree(modules,pkg),pin=report.digest;
    assert.equal(verifyInstalledDependencyTree(join(b,'node_modules'),pkg,pin).digest,pin);
    assert.equal(report.packageDerivation,'UNVERIFIED');
    assert.throws(()=>verifyInstalledDependencyTree(modules,pkg,'0'.repeat(64)),/commitment mismatch/);
    const alias=join(modules,'alias');symlinkSync(file,alias);
    assert.throws(()=>measureInstalledDependencyTree(modules,pkg),/Unsafe installed dependency file/);rmSync(alias);
    linkSync(file,alias);assert.throws(()=>measureInstalledDependencyTree(modules,pkg),/Unsafe installed dependency file/);rmSync(alias);
    chmodSync(file,0o777);assert.throws(()=>measureInstalledDependencyTree(modules,pkg),/Unsafe installed dependency file/);chmodSync(file,0o644);
    const run=(x,y,p)=>runDualApplicationBuild(x,y,commit,source.digest,pkg,tool,'TEST_ONLY_NO_DEPLOYMENT',p);
    const result=await run(a,b,pin);
    assert.equal(JSON.parse(result.encoded)[0],2);assert.equal(result.installedDependencyDigest,pin);
    assert.equal(result.installedDependencyIdentity,'PINNED_TREE_MATCH_AT_THREE_BOUNDARIES');
    assert.equal(result.authorization,'DENY');
    const c=workspace('c'),d=workspace('d');writeFileSync(join(d,'node_modules/extra'),'extra');
    await assert.rejects(run(c,d,pin),/Installed dependency commitment mismatch/);
    assert.equal(existsSync(join(c,'.next')),false);
    const changing=code+"fs.writeFileSync('node_modules/extra','changed');";
    const e=workspace('e',changing),f=workspace('f',changing),changePin=measureInstalledDependencyTree(join(e,'node_modules'),pkg).digest;
    await assert.rejects(run(e,f,changePin),/Installed dependency commitment mismatch/);
    assert.equal(existsSync(join(f,'.next')),false);
  }finally{rmSync(base,{recursive:true,force:true});}
});
