import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { consumeRecoveryChallenge } from '../scripts/recovery-challenge-replay.mjs';
import { encodeSignedTransition } from '../scripts/signed-governance-transition.mjs';
import { persistFullState } from '../scripts/durable-full-state.mjs';
import { buildIntegratedAssurance, reverifyIntegratedAssurance } from '../scripts/integrated-constitutional-assurance.mjs';

test('phase 230 reproduces complete stored evidence and rejects detached or altered reports', () => {
  const root=mkdtempSync(join(tmpdir(),'palaco-assurance-'));
  try {
    const previousDigest='1'.repeat(64),firstDigest='a'.repeat(64),secondDigest='b'.repeat(64);
    const comparisonDigest=createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0'+
      'previous='+previousDigest+'\ngeneration=2\nfirst='+firstDigest+'\nsecond='+secondDigest+'\n').digest('hex');
    const encoded=encodeGovernanceReviewEnvelope({generation:2,previousDigest,firstDigest,secondDigest,
      comparisonDigest,selectedNextDigest:firstDigest,observedDigest:previousDigest,lockPresent:true});
    const incident=digestGovernanceReviewEnvelope(encoded), path=join(root,incident+'.quarantine');
    writeFileSync(path,encoded);
    const history=[incident], anchor=candidateQuarantineCheckpoint(history);
    const registry=createRecoveryChallengeRegistry();
    const record=registry.register(root,history,1,anchor.head,incident);
    const spent=consumeRecoveryChallenge(root,registry,record.id);
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const der=publicKey.export({format:'der',type:'spki'});
    const fp=createHash('sha256').update(der).digest('hex');
    const message=encodeSignedTransition(incident,anchor.head,1,record.id,spent.digest,firstDigest,fp);
    const sig=sign(null,Buffer.from(message),privateKey).toString('hex');
    const bundle=persistFullState(root,registry,history,1,anchor.head,record.id,firstDigest,der.toString('hex'),fp,sig);
    const args=[root,history,1,anchor.head,fp,[bundle.bundleDigest],[record.id]];
    const report=buildIntegratedAssurance(...args);
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.governance,'HOLD');
    assert.equal(report.certification,'NOT_CERTIFIED');
    assert.equal(report.openConditions.length,9);
    assert.ok(Object.isFrozen(report.openConditions));
    assert.equal(reverifyIntegratedAssurance(report.encoded,report.digest,...args).reproduction,'VERIFIED');
    assert.throws(()=>reverifyIntegratedAssurance(report.encoded,'0'.repeat(64),...args),/commitment mismatch/);
    const forged=report.encoded.replace('"DENY"','"ALLOW"');
    const forgedDigest=createHash('sha256').update('PALACO-BOOK1-INTEGRATED-ASSURANCE-IV-SHA256-V1\0').update(forged).digest('hex');
    assert.throws(()=>reverifyIntegratedAssurance(forged,forgedDigest,...args),/reproduction mismatch/);
    assert.throws(()=>buildIntegratedAssurance(root,history,1,anchor.head,fp,[],[record.id]),/inventory mismatch/);
    writeFileSync(path,'tampered');
    assert.throws(()=>reverifyIntegratedAssurance(report.encoded,report.digest,...args));
    writeFileSync(path,encoded);
    unlinkSync(join(root,record.id+'.spent'));
    assert.throws(()=>reverifyIntegratedAssurance(report.encoded,report.digest,...args),/inventory mismatch/);
  } finally {rmSync(root,{recursive:true,force:true});}
});
