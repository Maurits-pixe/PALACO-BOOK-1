import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { consumeRecoveryChallenge } from '../scripts/recovery-challenge-replay.mjs';
import { encodeSignedTransition } from '../scripts/signed-governance-transition.mjs';
import { persistFullState, readFullState } from '../scripts/durable-full-state.mjs';

test('phase 228 persists and independently replays bounded canonical evidence without granting authority', () => {
  const root=mkdtempSync(join(tmpdir(),'palaco-full-state-'));
  try {
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64);
    const comparisonDigest=createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+
      'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n').digest('hex');
    const encoded=encodeGovernanceReviewEnvelope({generation:2,previousDigest,firstDigest,secondDigest,
      comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(encoded);
    writeFileSync(join(root,incident+'.quarantine'),encoded);
    const history=[incident], anchor=candidateQuarantineCheckpoint(history);
    const registry=createRecoveryChallengeRegistry();
    const record=registry.register(root,history,1,anchor.head,incident);
    const spent=consumeRecoveryChallenge(root,registry,record.id);
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const der=publicKey.export({format:'der',type:'spki'});
    const fp=createHash('sha256').update(der).digest('hex');
    const message=encodeSignedTransition(incident,anchor.head,1,record.id,spent.digest,firstDigest,fp);
    const sig=sign(null,Buffer.from(message),privateKey).toString('hex');
    const publish=(signature=sig)=>persistFullState(root,registry,history,1,anchor.head,record.id,firstDigest,der.toString('hex'),fp,signature);
    assert.throws(()=>publish('0'.repeat(128)),/signature/);
    const result=publish();
    const read=(head=anchor.head,fingerprint=fp)=>readFullState(root,result.bundleDigest,1,head,fingerprint);
    assert.deepEqual(read(),result);
    assert.equal(result.authorization,'DENY');
    assert.equal(result.recoveryExecution,'BLOCKED');
    assert.equal(result.registrationCustody,'UNVERIFIED');
    assert.throws(()=>publish(),{code:'EEXIST'});
    assert.throws(()=>read(secondDigest),/anchor mismatch/);
    assert.throws(()=>read(anchor.head,secondDigest),/anchor mismatch/);
    const spentPath=join(root,record.id+'.spent');
    unlinkSync(spentPath);
    assert.throws(()=>read());
    const path=join(root,result.bundleDigest+'.full-state');
    writeFileSync(path,'tampered');
    assert.throws(()=>read(),/digest mismatch/);
    unlinkSync(path);
    symlinkSync(join(root,incident+'.quarantine'),path);
    assert.throws(()=>read());
  } finally {rmSync(root,{recursive:true,force:true});}
});
