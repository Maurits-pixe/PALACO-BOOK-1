import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,mkdirSync,rmSync,writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { observeEvidenceSnapshot } from '../scripts/evidence-snapshot-verification.mjs';
import { measureSnapshotVerification } from '../scripts/measured-platform-resource-assurance.mjs';
test('phase 249 measures actual two-pass snapshot verification in a bounded child',{timeout:20000},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-measure-'));
  try{
    const evidence=join(root,'evidence'),issuance=join(root,'issuance');
    mkdirSync(evidence);mkdirSync(issuance);
    for(let i=0;i<32;i++)writeFileSync(join(evidence,i.toString(16).padStart(64,'0')+'.quarantine'),Buffer.alloc(600,65));
    for(let i=0;i<8;i++)writeFileSync(join(issuance,i.toString(16).padStart(64,'0')+'.issuance'),Buffer.alloc(4096,66));
    const anchor=observeEvidenceSnapshot(evidence,issuance);
    const report=measureSnapshotVerification(evidence,issuance,anchor.digest);
    assert.equal(report.digest,anchor.digest);
    assert.equal(report.fileCount,40);
    assert.equal(report.bytesReadBudget,2*(32*601+8*4097));
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.platformCertification,'NOT_CERTIFIED');
    assert.equal(report.hardResourceIsolation,'UNVERIFIED');
    assert.ok(report.wallMs<=report.limits.wallMs);
    assert.ok(report.peakRssKiB>0&&report.peakRssKiB<=report.limits.peakRssKiB);
    assert.ok(report.cpuMicros>=0);
    assert.ok(Object.isFrozen(report));
    console.log('PHASE_249_MEASUREMENTS '+JSON.stringify(report));
    assert.throws(()=>measureSnapshotVerification(evidence,issuance,'0'.repeat(64)),/worker failed/);
    assert.throws(()=>measureSnapshotVerification(evidence,issuance,'bad'),/Invalid measurement input/);
    assert.throws(()=>measureSnapshotVerification('',issuance,anchor.digest),/Invalid measurement input/);
    assert.throws(()=>measureSnapshotVerification(evidence,evidence,anchor.digest),/worker failed/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
