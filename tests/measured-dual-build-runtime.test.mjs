import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,realpathSync,chmodSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectApplicationSourceInventory} from '../scripts/application-source-inventory.mjs';
import {measureInstalledDependencyTree} from '../scripts/installed-dependency-tree-measurement.mjs';
import {measureBuildToolchain} from '../scripts/measured-build-toolchain.mjs';
import {runDualApplicationBuild} from '../scripts/actual-dual-application-build.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 326.5 measured Node executable and toolchain commitment bind dual subprocess review',{skip:process.platform!=='linux'||!['x64','arm64'].includes(process.arch)},async()=>{
  const base=mkdtempSync(join(tmpdir(),'palaco-measured-dual-')),pkg='a'.repeat(64);
  try{
    const repo=join(base,'source');mkdirSync(repo);writeFileSync(join(repo,'input.txt'),'demo');
    const git=(dir,...args)=>execFileSync('/usr/bin/git',['-C',dir,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
    git(repo,'init','-q');git(repo,'add','.');git(repo,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git(repo,'rev-parse','HEAD').trim(),source=collectApplicationSourceInventory(repo,commit);
    const code="const fs=require('node:fs');fs.mkdirSync('.next');fs.writeFileSync('.next/result','demo');";
    function workspace(name){
      const dir=join(base,name);git(base,'clone','-q','--no-hardlinks',repo,dir);
      mkdirSync(join(dir,'node_modules/next/dist/bin'),{recursive:true});
      writeFileSync(join(dir,'node_modules/next/dist/bin/next'),code);return dir;
    }
    const a=workspace('a'),b=workspace('b'),installed=measureInstalledDependencyTree(join(a,'node_modules'),pkg).digest;
    const tools=['NODE','NPM','TYPESCRIPT','NEXT','NATIVE_COMPILER'].map(id=>{
      const path=id==='NODE'?realpathSync(process.execPath):join(base,id),executable=['NODE','NATIVE_COMPILER'].includes(id);
      if(id!=='NODE'){writeFileSync(path,id);chmodSync(path,executable?0o755:0o644);}
      const bytes=readFileSync(path);
      return [id,path,id==='NODE'?process.version:'fixture',bytes.length,sha(bytes),executable];
    });
    const toolPin=measureBuildToolchain(tools).digest;
    const run=(rows,p=toolPin)=>runDualApplicationBuild(a,b,commit,source.digest,pkg,p,'TEST_ONLY_NO_DEPLOYMENT',installed,'STRICT_V1',rows);
    await assert.rejects(run(tools,'0'.repeat(64)),/Toolchain commitment mismatch/);
    const wrong=tools.map(r=>r[0]==='NODE'?[r[0],r[1],'v0.0.0',...r.slice(3)]:r);
    await assert.rejects(run(wrong,measureBuildToolchain(wrong).digest),/Measured Node runtime binding mismatch/);
    assert.equal(existsSync(join(a,'.next')),false);
    const result=await run(tools);
    assert.equal(JSON.parse(result.encoded)[0],3);
    assert.equal(result.nodeRuntimeBinding,'MEASURED_NODE_PATH_AND_VERSION_MATCH');
    assert.equal(result.toolchainMeasurement,'PINNED_FILES_AT_THREE_BOUNDARIES');
    assert.equal(result.toolchainUsage,'UNVERIFIED');assert.equal(result.authorization,'DENY');
    assert.equal(readFileSync(join(b,'.next/result'),'utf8'),'demo');
  }finally{rmSync(base,{recursive:true,force:true});}
});
