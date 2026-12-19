import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,rmSync,writeFileSync,readFileSync,readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { probeStorageDurability } from '../scripts/cross-platform-durability-assurance.mjs';
test('phase 259 probes exclusive publication, synchronization and independent readback without touching existing evidence',{timeout:15000},()=>{
  if(!['linux','darwin'].includes(process.platform)){
    assert.throws(()=>probeStorageDurability('unused'),/Unsupported durability platform/);
    return;
  }
  const root=mkdtempSync(join(tmpdir(),'palaco-durability-test-'));
  try{
    const existing=join(root,'existing-evidence');writeFileSync(existing,'preserved');
    const report=probeStorageDurability(root);
    assert.equal(report.platform,process.platform);
    assert.equal(report.arch,process.arch);
    assert.equal(report.exclusivePublication,'OBSERVED');
    assert.equal(report.duplicatePublication,'REJECTED');
    assert.equal(report.fileSync,'SUCCEEDED');
    assert.equal(report.directorySync,'SUCCEEDED');
    assert.equal(report.independentRead,'OBSERVED_MATCH');
    assert.equal(report.powerLossDurability,'UNVERIFIED');
    assert.equal(report.crossPlatformCertification,'NOT_CERTIFIED');
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(readFileSync(existing,'utf8'),'preserved');
    assert.deepEqual(readdirSync(root),['existing-evidence']);
    assert.throws(()=>probeStorageDurability(''),/Invalid durability probe root/);
    assert.throws(()=>probeStorageDurability(existing));
    assert.deepEqual(readdirSync(root),['existing-evidence']);
    console.log('PHASE_259_STORAGE '+JSON.stringify(report));
  }finally{rmSync(root,{recursive:true,force:true});}
});
