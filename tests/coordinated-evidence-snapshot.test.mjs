import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {observeEvidenceSnapshot} from '../scripts/evidence-snapshot-verification.mjs';
import {verifyCoordinatedSnapshot,coordinateEvidenceWrite} from '../scripts/coordinated-evidence-snapshot.mjs';
test('phase 277 cooperative coordination blocks competing writers and retains failed transaction lock',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-coordination-'));
  try{
    const c=join(root,'coord'),e=join(root,'evidence'),i=join(root,'issuance');
    for(const p of [c,e,i])mkdirSync(p);
    const file=join(e,'a'.repeat(64)+'.quarantine'),lock=join(c,'.palaco-evidence-transaction-v1');
    writeFileSync(file,'original');const before=observeEvidenceSnapshot(e,i).digest;
    writeFileSync(file,'updated');const after=observeEvidenceSnapshot(e,i).digest;
    writeFileSync(file,'original');
    const check=()=>verifyCoordinatedSnapshot(c,e,i,before);
    assert.equal(check().atomicity,'COOPERATIVE_ONLY');
    assert.equal(existsSync(lock),false);
    assert.throws(()=>verifyCoordinatedSnapshot(e,e,i,before),/separate/);
    const result=coordinateEvidenceWrite(c,e,i,before,after,()=>{
      assert.throws(check,/EEXIST/);
      writeFileSync(file,'updated');
    });
    assert.equal(result.after,after);
    assert.equal(result.authorization,'DENY');
    assert.equal(existsSync(lock),false);
    assert.equal(verifyCoordinatedSnapshot(c,e,i,after).digest,after);
    assert.throws(()=>coordinateEvidenceWrite(c,e,i,after,before,()=>{}),/post-state mismatch/);
    assert.equal(existsSync(lock),true);
    assert.throws(()=>verifyCoordinatedSnapshot(c,e,i,after),/EEXIST/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
test('phase 277 rejects stale pre-state and preserves lock',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-stale-'));
  try{
    const c=join(root,'coord'),e=join(root,'evidence'),i=join(root,'issuance');
    for(const p of [c,e,i])mkdirSync(p);
    const digest=observeEvidenceSnapshot(e,i).digest;
    let invoked=false;
    assert.throws(()=>coordinateEvidenceWrite(c,e,i,'0'.repeat(64),digest,()=>{invoked=true;}),/anchor mismatch/);
    assert.equal(invoked,false);
    assert.throws(()=>verifyCoordinatedSnapshot(c,e,i,digest),/EEXIST/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
