import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createRecoveryChallengeRegistry } from '../scripts/recovery-challenge-registry.mjs';
import { candidateQuarantineCheckpoint } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';

test('phase 225 registers distinct immutable challenges bound to a verified historical incident', () => {
  const root = mkdtempSync(join(tmpdir(), 'palaco-challenge-'));
  try {
    const previousDigest = '1'.repeat(64), firstDigest = 'a'.repeat(64), secondDigest = 'b'.repeat(64);
    const comparisonDigest = createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0' +
      'previous=' + previousDigest + '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + secondDigest + '\n').digest('hex');
    const encoded = encodeGovernanceReviewEnvelope({ generation: 2, previousDigest, firstDigest, secondDigest,
      comparisonDigest, selectedNextDigest: firstDigest, observedDigest: previousDigest, lockPresent: true });
    const incident = digestGovernanceReviewEnvelope(encoded);
    const anchor = candidateQuarantineCheckpoint([incident]);
    const registry = createRecoveryChallengeRegistry();
    assert.throws(() => registry.register(root, [incident], 1, anchor.head, incident));
    writeFileSync(join(root, incident + '.quarantine'), encoded);
    const a = registry.register(root, [incident], 1, anchor.head, incident);
    const b = registry.register(root, [incident], 1, anchor.head, incident);
    assert.notEqual(a.id, b.id);
    assert.notEqual(a.nonce, b.nonce);
    assert.equal(a.incident, incident);
    assert.equal(a.head, anchor.head);
    assert.equal(a.count, 1);
    assert.equal(a.authorization, 'DENY');
    assert.equal(a.recoveryExecution, 'BLOCKED');
    assert.equal(registry.read(a.id), a);
    assert.throws(() => { a.incident = firstDigest; }, TypeError);
    assert.throws(() => createRecoveryChallengeRegistry().read(a.id), /Unknown/);
    assert.throws(() => registry.register(root, [incident], 1, anchor.head, firstDigest), /absent/);
    assert.throws(() => registry.register(root, [incident], 1, firstDigest, incident), /anchor mismatch/);
    assert.throws(() => registry.register(root, [,incident], 2, anchor.head, incident), /Invalid/);
    assert.throws(() => registry.read('invalid'), /Invalid/);
    writeFileSync(join(root, incident + '.quarantine'), encoded.replace('lock=1', 'lock=0'));
    assert.throws(() => registry.register(root, [incident], 1, anchor.head, incident));
  } finally { rmSync(root, { recursive: true, force: true }); }
});
