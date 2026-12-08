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
import { encodeSignedTransition, verifySignedGovernanceTransition } from '../scripts/signed-governance-transition.mjs';

test('phase 227 binds signed transition to anchored incident, challenge, spent evidence and selected candidate', () => {
  const root = mkdtempSync(join(tmpdir(), 'palaco-transition-'));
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
    const spent = consumeRecoveryChallenge(root, registry, record.id);
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({format:'der',type:'spki'});
    const fp = createHash('sha256').update(der).digest('hex');
    const message = encodeSignedTransition(incident, anchor.head, 1, record.id, spent.digest, firstDigest, fp);
    const sig = sign(null, Buffer.from(message), privateKey).toString('hex');
    const check = (next=firstDigest, fingerprint=fp, signature=sig, head=anchor.head, challenge=record.id) =>
      verifySignedGovernanceTransition(root, registry, [incident], 1, head, challenge, next, der.toString('hex'), fingerprint, signature);
    const verified = check();
    assert.equal(verified.authorization, 'DENY');
    assert.equal(verified.recoveryExecution, 'BLOCKED');
    assert.equal(verified.independence, 'UNVERIFIED');
    assert.throws(() => check(secondDigest), /candidate mismatch/);
    assert.throws(() => check(firstDigest, '0'.repeat(64)), /Untrusted/);
    assert.throws(() => check(firstDigest, fp, '0'.repeat(128)), /signature/);
    assert.throws(() => check(firstDigest, fp, sig, secondDigest), /challenge mismatch/);
    const other = registry.register(root, [incident], 1, anchor.head, incident);
    assert.throws(() => check(firstDigest, fp, sig, anchor.head, other.id));
    consumeRecoveryChallenge(root, registry, other.id);
    assert.throws(() => check(firstDigest, fp, sig, anchor.head, other.id), /signature/);
    unlinkSync(join(root, record.id + '.spent'));
    assert.throws(() => check());
  } finally { rmSync(root, {recursive:true,force:true}); }
});
