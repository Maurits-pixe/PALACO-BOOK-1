import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {withSharedEvidenceWriter,assertSharedWriterIdle,assertPublicationAbsent} from '../scripts/shared-evidence-writer-protocol.mjs';
test('phase 287 different writer kinds share one lock and preflight refusal is nonmutating',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-shared-writer-'));
  try{
    const name='a'.repeat(64)+'.nonce-issuance';
    withSharedEvidenceWriter(root,'NONCE_ISSUANCE',dir=>{
      assert.throws(()=>assertSharedWriterIdle(dir),/busy or interrupted/);
      assert.throws(()=>withSharedEvidenceWriter(dir,'MONITOR_CHECKPOINT',()=>{}),/EEXIST/);
      writeFileSync(join(dir,name),'fixture');
    });
    assert.equal(assertSharedWriterIdle(root),true);
    let invoked=false;
    assert.throws(()=>withSharedEvidenceWriter(root,'NONCE_ISSUANCE',()=>{invoked=true;},dir=>assertPublicationAbsent(dir,name)),/EEXIST/);
    assert.equal(invoked,false);
    assert.equal(assertSharedWriterIdle(root),true);
    assert.throws(()=>withSharedEvidenceWriter(root,'FRESHNESS_CONSUMPTION',()=>{throw Error('uncertain write');}),/uncertain write/);
    assert.throws(()=>assertSharedWriterIdle(root),/busy or interrupted/);
    assert.throws(()=>withSharedEvidenceWriter(root,'SPLIT_VIEW_INCIDENT',()=>{}),/EEXIST/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
