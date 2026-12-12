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
