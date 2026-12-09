import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {collectCrashSource} from '../scripts/exact-source-crash-reproduction.mjs';
test('phase 285 source inventory reads exact commit blobs rather than mutable checkout',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-source-test-'));
  const git=(...args)=>execFileSync('/usr/bin/git',['-C',root,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}});
  try{
    git('init','-q');mkdirSync(join(root,'tests'));mkdirSync(join(root,'scripts'));
    const target=join(root,'tests/controlled-crash-fault-injection.test.mjs');
    writeFileSync(target,'original test');writeFileSync(join(root,'scripts/helper.mjs'),'original helper');
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','original');
    const commit=git('rev-parse','HEAD').trim(),source=collectCrashSource(root,commit);
    assert.equal(source.files.length,2);
    assert.equal(source.files.find(r=>r[0].startsWith('tests/'))[1].toString(),'original test');
    writeFileSync(target,'modified checkout');
    assert.equal(collectCrashSource(root,commit).digest,source.digest);
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','modified');
    assert.notEqual(collectCrashSource(root,git('rev-parse','HEAD').trim()).digest,source.digest);
    assert.throws(()=>collectCrashSource(root,'main'),/Invalid source anchor/);
    assert.throws(()=>collectCrashSource(root,'0'.repeat(40)),/Source Git inspection failed/);
    assert.throws(()=>collectCrashSource('relative',commit),/Invalid source root/);
    symlinkSync('helper.mjs',join(root,'scripts/link.mjs'));
    git('add','.');git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','link');
    assert.throws(()=>collectCrashSource(root,git('rev-parse','HEAD').trim()),/Invalid source module tree entry/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
