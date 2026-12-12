import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectApplicationSourceInventory} from '../scripts/application-source-inventory.mjs';
import {runDualApplicationBuild} from '../scripts/actual-dual-application-build.mjs';
// Synthetic CLI fixtures exercise the actual subprocess runner, not the Next.js compiler.
test('phase 326.1 real subprocess execution, output comparison and failure propagation',{skip:process.platform!=='linux'},async()=>{
  const base=mkdtempSync(join(tmpdir(),'palaco-dual-execution-'));
  const git=(dir,...args)=>execFileSync('/usr/bin/git',['-C',dir,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    const repo=join(base,'source');mkdirSync(repo);
    writeFileSync(join(repo,'input.txt'),'PALACO DEMO');
    git(repo,'init','-q');git(repo,'add','.');git(repo,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture');
    const commit=git(repo,'rev-parse','HEAD').trim(),source=collectApplicationSourceInventory(repo,commit);
    const fixture="const fs=require('node:fs');if(process.argv[2]!=='build')process.exit(2);fs.mkdirSync('.next');fs.writeFileSync('.next/result.txt',fs.readFileSync('input.txt'));";
    function workspace(name,code=fixture){
      const dir=join(base,name);
      git(base,'clone','-q','--no-hardlinks',repo,dir);
      mkdirSync(join(dir,'node_modules/next/dist/bin'),{recursive:true});
      writeFileSync(join(dir,'node_modules/next/dist/bin/next'),code);
      return dir;
    }
    const run=(a,b)=>runDualApplicationBuild(a,b,commit,source.digest,'a'.repeat(64),'b'.repeat(64),'TEST_ONLY_NO_DEPLOYMENT');
    const a=workspace('a'),b=workspace('b'),report=await run(a,b);
    assert.equal(readFileSync(join(a,'.next/result.txt'),'utf8'),'PALACO DEMO');
    assert.equal(readFileSync(join(b,'.next/result.txt'),'utf8'),'PALACO DEMO');
    assert.equal(report.outputComparison,'TWO_SUPPLIED_OUTPUT_TREES_MATCH');
    assert.equal(report.authorization,'DENY');assert.equal(report.networkIsolation,'NOT_ENFORCED');
    const c=workspace('c'),d=workspace('d',fixture+"fs.writeFileSync('.next/result.txt','different');");
    await assert.rejects(run(c,d),/Build output reproducibility mismatch/);
    const e=workspace('e','process.exit(7)'),f=workspace('f');
    await assert.rejects(run(e,f),/Next build failed/);
    assert.equal(existsSync(join(f,'.next')),false);
    const x=workspace('x'),y=workspace('y');
    writeFileSync(join(y,'.env.local'),'UNTRACKED=1');
    await assert.rejects(run(x,y),/Unexpected dual build source entry/);
    assert.equal(existsSync(join(x,'.next')),false);
    const j=workspace('j',fixture+"fs.writeFileSync('untracked.txt','new input');"),k=workspace('k');
    await assert.rejects(run(j,k),/Unexpected dual build source entry/);
    assert.equal(existsSync(join(k,'.next')),false);
    const g=workspace('g',fixture+"fs.writeFileSync('input.txt','changed');"),h=workspace('h');
    await assert.rejects(run(g,h),/Dual build source/);
    assert.equal(existsSync(join(h,'.next')),false);
  }finally{rmSync(base,{recursive:true,force:true});}
});
