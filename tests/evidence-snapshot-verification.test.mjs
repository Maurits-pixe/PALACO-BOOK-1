import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,mkdirSync,rmSync,writeFileSync,unlinkSync,symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { observeEvidenceSnapshot,verifyEvidenceSnapshot } from '../scripts/evidence-snapshot-verification.mjs';
test('phase 247 binds all four evidence classes and refuses substitution or invalid files',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-snapshot-'));
  try{
    const evidence=join(root,'evidence'),issuance=join(root,'issuance');
    mkdirSync(evidence);mkdirSync(issuance);
    const paths=[join(evidence,'a'.repeat(64)+'.quarantine'),join(evidence,'b'.repeat(64)+'.spent'),
      join(evidence,'c'.repeat(64)+'.full-state'),join(issuance,'b'.repeat(64)+'.issuance')];
    for(const p of paths)writeFileSync(p,'original');
    const original=observeEvidenceSnapshot(evidence,issuance);
    assert.equal(original.fileCount,4);
    assert.equal(original.bytesReadBudget,72);
    assert.equal(original.atomicity,'UNVERIFIED');
    assert.equal(original.authorization,'DENY');
    assert.equal(original.recoveryExecution,'BLOCKED');
    assert.equal(verifyEvidenceSnapshot(evidence,issuance,original.digest).integrity,'MATCHES_SUPPLIED_EXTERNAL_DIGEST');
    const check=()=>verifyEvidenceSnapshot(evidence,issuance,original.digest);
    for(const p of paths){
      writeFileSync(p,'modified');assert.throws(check,/anchor mismatch/);
      writeFileSync(p,'original');assert.equal(check().digest,original.digest);
    }
    unlinkSync(paths[3]);assert.throws(check,/anchor mismatch/);
    symlinkSync(paths[0],paths[3]);assert.throws(check,/Invalid snapshot entry/);
    unlinkSync(paths[3]);writeFileSync(paths[3],'original');
    writeFileSync(paths[0],'x'.repeat(601));assert.throws(check,/Invalid snapshot file/);
    writeFileSync(paths[0],'original');
    const extra=join(evidence,'invalid.spent');writeFileSync(extra,'x');
    assert.throws(check,/Invalid snapshot entry/);unlinkSync(extra);
    assert.throws(()=>observeEvidenceSnapshot(evidence,evidence),/distinct/);
    assert.throws(()=>verifyEvidenceSnapshot(evidence,issuance,'bad'),/Invalid snapshot anchor/);
    assert.equal(check().digest,original.digest);
  }finally{rmSync(root,{recursive:true,force:true});}
});
