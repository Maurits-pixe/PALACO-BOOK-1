import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,mkdirSync,rmSync,writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { observeEvidenceSnapshot } from '../scripts/evidence-snapshot-verification.mjs';
import { verifySnapshotWithKernelLimits } from '../scripts/os-enforced-resource-isolation.mjs';
test('phase 258 verifies snapshot under Linux kernel limits and refuses invalid evidence',{timeout:20000},()=>{
  if(process.platform!=='linux'){
    assert.throws(()=>verifySnapshotWithKernelLimits('a','b','0'.repeat(64)),/Unsupported kernel resource platform/);
    return;
  }
  const root=mkdtempSync(join(tmpdir(),'palaco-rlimit-'));
  try{
    const evidence=join(root,'evidence'),issuance=join(root,'issuance');
    mkdirSync(evidence);mkdirSync(issuance);
    const file=join(evidence,'a'.repeat(64)+'.quarantine');
    writeFileSync(file,'fixture');
    const anchor=observeEvidenceSnapshot(evidence,issuance);
    const report=verifySnapshotWithKernelLimits(evidence,issuance,anchor.digest);
    assert.equal(report.digest,anchor.digest);
    assert.equal(report.fileCount,1);
    assert.equal(report.bytesReadBudget,16);
    assert.equal(report.limitsVerified,true);
    assert.equal(report.resourcePolicy,'LINUX_RLIMITS_CONFIRMED_BY_WORKER');
    assert.equal(report.rssHardLimit,'NOT_ESTABLISHED');
    assert.equal(report.sandbox,'NOT_ESTABLISHED');
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.throws(()=>verifySnapshotWithKernelLimits(evidence,issuance,'bad'),/Invalid kernel worker anchor/);
    assert.throws(()=>verifySnapshotWithKernelLimits('',issuance,anchor.digest),/Invalid kernel worker path/);
    assert.throws(()=>verifySnapshotWithKernelLimits(evidence,issuance,'0'.repeat(64)),/worker failed/);
    writeFileSync(file,'changed');
    assert.throws(()=>verifySnapshotWithKernelLimits(evidence,issuance,anchor.digest),/worker failed/);
    // Independent probe of actual kernel CPU enforcement using an isolated busy child.
    const cpu=spawnSync('/usr/bin/prlimit',['--cpu=1:1','--',process.execPath,'-e','while(true){}'],
      {timeout:5000,killSignal:'SIGKILL',env:{PATH:'/usr/bin:/bin'}});
    assert.ifError(cpu.error);
    assert.equal(cpu.signal,'SIGKILL');
  }finally{rmSync(root,{recursive:true,force:true});}
});
