// Phase 224: read-only historical continuity, never authorization.
import { createHash } from 'node:crypto';
import { readGovernanceQuarantine } from './run-tests-bounded.mjs';

const DOMAIN = 'PALACO-BOOK1-QUARANTINE-CHAIN-V1\0';
const MAX = 10000;
const ZERO = '0'.repeat(64);
function digest(value) {
  if (typeof value !== 'string' || value.length !== 64 || !/^[0-9a-f]{64}$/.test(value))
    throw new Error('Invalid quarantine digest');
  return value;
}
function step(previous, incident, sequence) {
  return createHash('sha256').update(DOMAIN + sequence + '\n' +
    previous + '\n' + incident + '\n', 'utf8').digest('hex');
}
function snapshot(input) {
  if (!Array.isArray(input) || input.length > MAX) throw new Error('Invalid quarantine history');
  const count = input.length;
  const ids = [];
  const seen = new Set();
  for (let i = 0; i < count; i++) {
    const slot = Object.getOwnPropertyDescriptor(input, String(i));
    if (!slot || !Object.hasOwn(slot, 'value')) throw new Error('Invalid quarantine entry');
    const id = digest(slot.value);
    if (seen.has(id)) throw new Error('Duplicate quarantine incident');
    seen.add(id);
    ids.push(id);
  }
  return ids;
}
// Candidate checkpoints are not independently trusted merely by construction.
export function candidateQuarantineCheckpoint(incidentDigests) {
  const ids = snapshot(incidentDigests);
  let head = ZERO;
  for (let i = 0; i < ids.length; i++) head = step(head, ids[i], i + 1);
  return Object.freeze({ count: ids.length, head, authorization: 'DENY' });
}
// Both anchor values must come from independently trusted custody.
// Exact count and end digest detect omission, reordering and replacement.
export function verifyQuarantineHistory(directory, incidentDigests, trustedCount, trustedHead) {
  if (!Number.isSafeInteger(trustedCount) || trustedCount < 0 || trustedCount > MAX)
    throw new Error('Invalid trusted quarantine count');
  digest(trustedHead);
  const ids = snapshot(incidentDigests);
  const candidate = candidateQuarantineCheckpoint(ids);
  if (candidate.count !== trustedCount || candidate.head !== trustedHead)
    throw new Error('Quarantine history anchor mismatch');
  for (const id of ids) readGovernanceQuarantine(directory, id);
  return Object.freeze({ count: trustedCount, head: trustedHead,
    continuity: 'VERIFIED_AGAINST_SUPPLIED_ANCHOR', sourceEvidence: 'UNVERIFIED',
    custody: 'UNVERIFIED', recoveryExecution: 'BLOCKED', authorization: 'DENY' });
}
