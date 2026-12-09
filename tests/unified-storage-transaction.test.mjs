import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {encodeStorageIntent,runStorageTransaction,inspectStorageTransaction} from '../scripts/unified-storage-transaction.mjs';
import {withSharedEvidenceWriter,assertSharedWriterIdle} from '../scripts/shared-evidence-writer-protocol.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
test('phase 297 durable transaction completion and interrupted writer quarantine',{skip:process.platform!=='linux'},()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-transaction-'));
  try{
    const file=join(root,'state'),before=sha('before'),after=sha('after'),ctx='a'.repeat(64),id='1'.repeat(64),next='2'.repeat(64);
    writeFileSync(file,'before');
    const observe=dir=>sha(readFileSync(join(dir,'state')));
    const result=runStorageTransaction(root,id,before,after,ctx,observe,dir=>{
      assert.throws(()=>withSharedEvidenceWriter(dir,'NONCE_ISSUANCE',()=>{}),/EEXIST/);
      assert.equal(existsSync(join(dir,id+'.transaction-intent')),true);
      assert.equal(existsSync(join(dir,id+'.transaction-completion')),false);
      writeFileSync(file,'after');
    });
    assert.equal(result.state,'COMPLETION_RECORDED');
    assert.equal(result.authorization,'DENY');
    assert.equal(assertSharedWriterIdle(root),true);
    assert.equal(inspectStorageTransaction(root,id,before,after,ctx,result.intentDigest,result.digest).digest,result.digest);
    assert.throws(()=>inspectStorageTransaction(root,id,before,after,ctx,result.intentDigest,'0'.repeat(64)),/completion mismatch/);
    assert.throws(()=>inspectStorageTransaction(root,id,before,after,ctx,'0'.repeat(64),result.digest),/intent mismatch/);
    const target=sha('next');
    assert.throws(()=>runStorageTransaction(root,next,after,target,ctx,observe,()=>{
      writeFileSync(file,'partial');throw Error('interrupted');
    }),/interrupted/);
    const pin=sha(encodeStorageIntent(next,after,target,ctx));
    const interrupted=inspectStorageTransaction(root,next,after,target,ctx,pin,null);
    assert.equal(interrupted.disposition,'QUARANTINE_REQUIRED');
    assert.equal(interrupted.recoveryExecution,'BLOCKED');
    assert.throws(()=>assertSharedWriterIdle(root),/busy or interrupted/);
    assert.throws(()=>inspectStorageTransaction(root,next,after,target,ctx,pin,'0'.repeat(64)),/completion missing/);
    assert.throws(()=>withSharedEvidenceWriter(root,'MONITOR_CHECKPOINT',()=>{}),/EEXIST/);
  }finally{rmSync(root,{recursive:true,force:true});}
});
