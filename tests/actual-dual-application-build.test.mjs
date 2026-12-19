import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {checkDualBuildWorkspaces,runDualApplicationBuild} from '../scripts/actual-dual-application-build.mjs';
test('phase 326 rejects activation without explicit test scope and rejects overlapping workspaces',{skip:process.platform!=='linux'},async()=>{
  const base=mkdtempSync(join(tmpdir(),'palaco-dual-preflight-')),a=join(base,'a'),b=join(base,'b');
  try{
    for(const dir of [a,b]){
      mkdirSync(join(dir,'node_modules/next/dist/bin'),{recursive:true});
      writeFileSync(join(dir,'node_modules/next/dist/bin/next'),'throw Error("must not execute in preflight");');
    }
    assert.deepEqual(checkDualBuildWorkspaces(a,b),[a,b]);
    assert.throws(()=>checkDualBuildWorkspaces(a,a),/overlap/);
    const pin='a'.repeat(64),commit='b'.repeat(40);
    await assert.rejects(runDualApplicationBuild(a,b,commit,pin,pin,pin,'PRODUCTION'),/confirmation required/);
    await assert.rejects(runDualApplicationBuild(a,b,'invalid',pin,pin,pin,'TEST_ONLY_NO_DEPLOYMENT'),/Invalid dual build pin/);
    mkdirSync(join(b,'.next'));
    assert.throws(()=>checkDualBuildWorkspaces(a,b),/output already exists/);
  }finally{rmSync(base,{recursive:true,force:true});}
});
