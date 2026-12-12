import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encodeExternalAnchorRegistry } from '../scripts/external-trust-anchor-registry.mjs';
import { encodeHistoricalCheckpoint, verifyHistoricalCheckpointAdvance } from '../scripts/signed-historical-checkpoint.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex');
function pair(role){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const der=publicKey.export({format:'der',type:'spki'});
  return {privateKey,entry:{role,fingerprint:sha(der),publicKeyHex:der.toString('hex')}};
}
const signature=(body,p)=>sign(null,Buffer.from(body),p.privateKey).toString('hex');
test('phase 233 verifies registered checkpoint succession and rejects rollback, substitution and missing evidence',()=>{
  const root=mkdtempSync(join(tmpdir(),'palaco-checkpoint-'));
  try{
    const authority=pair('CUSTODY'), signer=pair('CHECKPOINT'), other=pair('TRANSITION');
    const registry=encodeExternalAnchorRegistry(1,[signer.entry,other.entry]);
    const rd=sha(registry),rs=signature(registry,authority);
    const history=[];
    for(const generation of [2,3]){
      const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64);
      const comparisonDigest=createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+
        'previous='+previousDigest+'\ngeneration='+generation+'\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n').digest('hex');
      const body=encodeGovernanceReviewEnvelope({generation,previousDigest,firstDigest,secondDigest,
        comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
      const id=digestGovernanceReviewEnvelope(body);
      history.push(id);writeFileSync(join(root,id+'.quarantine'),body);
    }
    const before=candidateQuarantineCheckpoint(history.slice(0,1)),after=candidateQuarantineCheckpoint(history);
    const prev=encodeHistoricalCheckpoint(1,'0'.repeat(64),1,before.head,rd,signer.entry.fingerprint);
    const pin=sha(prev);
    const next=encodeHistoricalCheckpoint(2,pin,2,after.head,rd,signer.entry.fingerprint);
    const check=(body=next,sig=signature(body,signer),ids=history,anchor=pin)=>
      verifyHistoricalCheckpointAdvance(root,ids,prev,anchor,body,sig,registry,rd,1,authority.entry.publicKeyHex,authority.entry.fingerprint,rs);
    const result=check();
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.equal(result.continuity,'VERIFIED_AGAINST_PINNED_PREDECESSOR');
    assert.throws(()=>check(next,'0'.repeat(128)),/signature/);
    assert.throws(()=>check(next,signature(next,signer),history,'0'.repeat(64)),/anchor mismatch/);
    assert.throws(()=>check(prev),/succession/);
    assert.throws(()=>check(encodeHistoricalCheckpoint(3,pin,2,after.head,rd,signer.entry.fingerprint)),/succession/);
    assert.throws(()=>check(encodeHistoricalCheckpoint(2,pin,1,before.head,rd,signer.entry.fingerprint)),/succession/);
    const wrong=encodeHistoricalCheckpoint(2,pin,2,after.head,rd,other.entry.fingerprint);
    assert.throws(()=>check(wrong,signature(wrong,other)),/not registered/);
    assert.throws(()=>check(next,signature(next,signer),[...history].reverse()),/prefix/);
    assert.throws(()=>check(next,signature(next,signer),history.slice(0,1)),/prefix/);
    unlinkSync(join(root,history[1]+'.quarantine'));
    assert.throws(()=>check());
  }finally{rmSync(root,{recursive:true,force:true});}
});
