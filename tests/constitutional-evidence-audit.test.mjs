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
import { persistFullState } from '../scripts/durable-full-state.mjs';
import { auditConstitutionalEvidence } from '../scripts/constitutional-evidence-audit.mjs';

test('phase 229 audits complete anchored inventory and refuses missing or unexpected evidence', () => {
  const root=mkdtempSync(join(tmpdir(),'palaco-audit-'));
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
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const der=publicKey.export({format:'der',type:'spki'});
    const fp=createHash('sha256').update(der).digest('hex');
    const audit=(bundles,spent)=>auditConstitutionalEvidence(root,history,1,anchor.head,fp,bundles,spent);
    assert.deepEqual(audit([],[]).orphanIncidents,[incident]);
    const record=registry.register(root,history,1,anchor.head,incident);
    const spent=consumeRecoveryChallenge(root,registry,record.id);
    assert.throws(()=>audit([],[record.id]),/Orphan spent/);
    const message=encodeSignedTransition(incident,anchor.head,1,record.id,spent.digest,firstDigest,fp);
    const sig=sign(null,Buffer.from(message),privateKey).toString('hex');
    const bundle=persistFullState(root,registry,history,1,anchor.head,record.id,firstDigest,der.toString('hex'),fp,sig);
    const bundles=[bundle.bundleDigest], used=[record.id];
    const report=audit(bundles,used);
    assert.equal(report.authorization,'DENY');
    assert.equal(report.recoveryExecution,'BLOCKED');
    assert.equal(report.independence,'UNVERIFIED');
    assert.deepEqual(report.orphanIncidents,[]);
    assert.equal(audit(bundles,used).digest,report.digest);
    assert.throws(()=>audit([],used),/inventory mismatch/);
    assert.throws(()=>audit(bundles,[]),/inventory mismatch/);
    assert.throws(()=>audit([...bundles,...bundles],used),/Duplicate/);
    const extra=join(root,secondDigest+'.quarantine');
    writeFileSync(extra,encoded);
    assert.throws(()=>audit(bundles,used),/inventory mismatch/);
    unlinkSync(extra);
    symlinkSync(path,extra);
    assert.throws(()=>audit(bundles,used),/file type/);
    unlinkSync(extra);
    writeFileSync(path,'tampered');
    assert.throws(()=>audit(bundles,used));
    unlinkSync(path);
    assert.throws(()=>audit(bundles,used),/inventory mismatch/);
  } finally {rmSync(root,{recursive:true,force:true});}
});
