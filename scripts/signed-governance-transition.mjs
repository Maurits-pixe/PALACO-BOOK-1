// Phase 227: signed transition evidence, never authority.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readConsumedRecoveryChallenge } from './recovery-challenge-replay.mjs';
import { verifyQuarantineHistory } from './quarantine-history.mjs';
import { readGovernanceQuarantine } from './run-tests-bounded.mjs';
function hex(v, size = 64) {
  if (typeof v !== 'string' || v.length !== size || !/^[0-9a-f]+$/.test(v))
    throw new Error('Invalid transition field');
  return v;
}
const sha = v => createHash('sha256').update(v).digest('hex');
export function encodeSignedTransition(incident, head, count, challenge, spent, next, fingerprint) {
  for (const v of [incident, head, challenge, spent, next, fingerprint]) hex(v);
  if (!Number.isSafeInteger(count) || count < 1 || count > 10000) throw new Error('Invalid transition count');
  return 'PALACO-BOOK1-SIGNED-TRANSITION-V1\n' +
    [incident, head, count, challenge, spent, next, fingerprint].join('\n') + '\n';
}
// Registry, directory, checkpoint and signer fingerprint must be supplied by trusted custody.
export function verifySignedGovernanceTransition(directory, registry, history, count, head,
  challenge, next, publicKeyHex, trustedFingerprint, signatureHex) {
  hex(challenge); hex(next); hex(trustedFingerprint); hex(signatureHex, 128); hex(publicKeyHex, 88);
  const der = Buffer.from(publicKeyHex, 'hex');
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(der) ||
      sha(der) !== trustedFingerprint) throw new Error('Untrusted transition signer');
  const record = registry.read(challenge);
  if (record.id !== challenge || record.status !== 'REGISTERED' || record.head !== head ||
      record.count !== count || record.authorization !== 'DENY') throw new Error('Transition challenge mismatch');
  const incident = hex(record.incident);
  if (!Array.isArray(history) || history.length > 10000) throw new Error('Invalid transition history');
  const ids = [];
  for (let i = 0, n = history.length; i < n; i++) {
    const d = Object.getOwnPropertyDescriptor(history, String(i));
    if (!d || !Object.hasOwn(d, 'value')) throw new Error('Invalid history entry');
    ids.push(hex(d.value));
  }
  verifyQuarantineHistory(directory, ids, count, head);
  if (!ids.includes(incident)) throw new Error('Transition incident absent');
  const review = readGovernanceQuarantine(directory, incident);
  if (next !== review.selectedNextDigest) throw new Error('Transition candidate mismatch');
  const spent = readConsumedRecoveryChallenge(directory, challenge);
  const encoded = encodeSignedTransition(incident, head, count, challenge, spent.digest, next, trustedFingerprint);
  if (!verify(null, Buffer.from(encoded), key, Buffer.from(signatureHex, 'hex')))
    throw new Error('Invalid transition signature');
  return Object.freeze({ digest: sha(encoded), incident, head, count, challenge, next,
    signer: trustedFingerprint, signature: 'VERIFIED_AGAINST_SUPPLIED_KEY',
    custody: 'UNVERIFIED', independence: 'UNVERIFIED', recoveryExecution: 'BLOCKED', authorization: 'DENY' });
}
