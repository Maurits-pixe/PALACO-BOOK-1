import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, symlinkSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';
import { consumeRecoveryChallenge, readConsumedRecoveryChallenge } from '../scripts/recovery-challenge-replay.mjs';

test('phase 226 publishes once, retains denial, and reads durable spent evidence', () => {
  const root = mkdtempSync(join(tmpdir(), 'palaco-replay-'));
  try {
    const previousDigest = '1'.repeat(64), firstDigest = 'a'.repeat(64), secondDigest = 'b'.repeat(64);
    const comparisonDigest = createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0' +
      'previous=' + previousDigest + '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + secondDigest + '\n').digest('hex');
    const encoded = encodeGovernanceReviewEnvelope({ generation: 2, previousDigest, firstDigest, secondDigest,
      comparisonDigest, selectedNextDigest: firstDigest, observedDigest: previousDigest, lockPresent: true });
    const incident = digestGovernanceReviewEnvelope(encoded);
    writeFileSync(join(root, incident + '.quarantine'), encoded);
    const anchor = candidateQuarantineCheckpoint([incident]);
    const registry = createRecoveryChallengeRegistry();
    const record = registry.register(root, [incident], 1, anchor.head, incident);
    assert.throws(() => readConsumedRecoveryChallenge(root, record.id));
    assert.throws(() => consumeRecoveryChallenge(root, registry, firstDigest), /Unknown/);
    const receipt = consumeRecoveryChallenge(root, registry, record.id);
    assert.equal(receipt.status, 'CONSUMED');
    assert.equal(receipt.authorization, 'DENY');
    assert.equal(receipt.recoveryExecution, 'BLOCKED');
    assert.throws(() => consumeRecoveryChallenge(root, registry, record.id), { code: 'EEXIST' });
    assert.deepEqual(readConsumedRecoveryChallenge(root, record.id), receipt);
    assert.throws(() => consumeRecoveryChallenge(root, createRecoveryChallengeRegistry(), record.id), /Unknown/);
    const path = join(root, record.id + '.spent');
    writeFileSync(path, 'tampered');
    assert.throws(() => readConsumedRecoveryChallenge(root, record.id), /Invalid/);
    assert.throws(() => consumeRecoveryChallenge(root, registry, record.id), { code: 'EEXIST' });
    unlinkSync(path);
    symlinkSync(join(root, incident + '.quarantine'), path);
    assert.throws(() => readConsumedRecoveryChallenge(root, record.id));
    assert.throws(() => consumeRecoveryChallenge(root, registry, record.id), { code: 'EEXIST' });
  } finally { rmSync(root, { recursive: true, force: true }); }
});
