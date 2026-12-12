import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,symlinkSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {measureInstalledDependencyTree,verifyInstalledDependencyTree} from '../scripts/installed-dependency-tree-measurement.mjs';
test('phase 326.4 explicit npm bin profile binds local executable targets and rejects unsafe links',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-bin-profile-')),pin='a'.repeat(64),profile='NPM_BIN_V2';
  try{
    mkdirSync(join(root,'next/dist/bin'),{recursive:true});mkdirSync(join(root,'.bin'));
    const target=join(root,'next/dist/bin/next'),link=join(root,'.bin/next');
    writeFileSync(target,'fixture');chmodSync(target,0o755);
    const strict=measureInstalledDependencyTree(root,pin);
    symlinkSync('../next/dist/bin/next',link);
    assert.throws(()=>measureInstalledDependencyTree(root,pin),/Unsafe installed dependency file/);
    const report=measureInstalledDependencyTree(root,pin,profile);
    assert.notEqual(report.digest,strict.digest);
    assert.equal(JSON.parse(report.encoded)[0],2);
    assert.deepEqual(JSON.parse(report.encoded)[2].find(r=>r[0]==='.bin/next').slice(0,4),['.bin/next','NPM_BIN_LINK','../next/dist/bin/next','next/dist/bin/next']);
    assert.equal(verifyInstalledDependencyTree(root,pin,report.digest,profile).digest,report.digest);
    assert.equal(report.authorization,'DENY');
    assert.throws(()=>verifyInstalledDependencyTree(root,pin,strict.digest,profile),/commitment mismatch/);
    chmodSync(target,0o644);assert.throws(()=>measureInstalledDependencyTree(root,pin,profile),/Unverified installed dependency link target/);chmodSync(target,0o755);
    for(const bad of ['/etc/passwd','../../outside','../next/../next/dist/bin/next','../missing']){
      rmSync(link);symlinkSync(bad,link);
      assert.throws(()=>measureInstalledDependencyTree(root,pin,profile),/installed dependency link target/);
    }
    rmSync(link);symlinkSync('../next/dist/bin/next',link);
    const arbitrary=join(root,'alias');symlinkSync('next/dist/bin/next',arbitrary);
    assert.throws(()=>measureInstalledDependencyTree(root,pin,profile),/Unsupported installed dependency link/);rmSync(arbitrary);
    writeFileSync(target,'changed');assert.throws(()=>verifyInstalledDependencyTree(root,pin,report.digest,profile),/commitment mismatch/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
