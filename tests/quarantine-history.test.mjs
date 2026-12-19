import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { candidateQuarantineCheckpoint, verifyQuarantineHistory } from '../scripts/quarantine-history.mjs';
import { encodeGovernanceReviewEnvelope, digestGovernanceReviewEnvelope } from '../scripts/run-tests-bounded.mjs';

const a = 'a'.repeat(64), b = 'b'.repeat(64);
test('phase 224 rejects truncation, reordering, duplicates and malformed inputs', () => {
  const anchor = candidateQuarantineCheckpoint([a,b]);
  for (const ids of [[], [a], [b,a], [a,'c'.repeat(64)]])
    assert.throws(() => verifyQuarantineHistory('.', ids, anchor.count, anchor.head), /anchor mismatch/);
  assert.throws(() => candidateQuarantineCheckpoint([a,a]), /Duplicate/);
  assert.throws(() => candidateQuarantineCheckpoint([,b]), /Invalid/);
  assert.throws(() => candidateQuarantineCheckpoint(['A'.repeat(64)]), /Invalid/);
  assert.throws(() => candidateQuarantineCheckpoint(new Array(10001)), /Invalid/);
});
test('phase 224 independently reads each anchored incident and rejects deletion or tampering', () => {
  const root = mkdtempSync(join(tmpdir(), 'palaco-history-'));
  try {
    const previousDigest = '1'.repeat(64), firstDigest = a, secondDigest = b;
    const comparisonDigest = createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0' +
      'previous=' + previousDigest + '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + secondDigest + '\n').digest('hex');
    const encoded = encodeGovernanceReviewEnvelope({ generation: 2, previousDigest, firstDigest, secondDigest,
      comparisonDigest, selectedNextDigest: a, observedDigest: previousDigest, lockPresent: true });
    const id = digestGovernanceReviewEnvelope(encoded);
    const anchor = candidateQuarantineCheckpoint([id]);
    const file = join(root, id + '.quarantine');
    assert.throws(() => verifyQuarantineHistory(root, [id], 1, anchor.head));
    writeFileSync(file, encoded);
    const result = verifyQuarantineHistory(root, [id], 1, anchor.head);
    assert.equal(result.authorization, 'DENY');
    assert.equal(result.custody, 'UNVERIFIED');
    assert.equal(result.recoveryExecution, 'BLOCKED');
    writeFileSync(file, encoded.replace('lock=1', 'lock=0'));
    assert.throws(() => verifyQuarantineHistory(root, [id], 1, anchor.head));
  } finally { rmSync(root, { recursive: true, force: true }); }
});
