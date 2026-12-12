// Phase 225: independent challenge registration, not recovery authority.
import { randomBytes, createHash } from 'node:crypto';
import { verifyQuarantineHistory } from './quarantine-history.mjs';
import { readGovernanceQuarantine } from './run-tests-bounded.mjs';
const DOMAIN = 'PALACO-BOOK1-RECOVERY-CHALLENGE-V1\0';
const MAX = 10000;
function hex(v) {
  if (typeof v !== 'string' || v.length !== 64 || !/^[0-9a-f]{64}$/.test(v))
    throw new Error('Invalid recovery challenge digest');
  return v;
}
function commitment(incident, head, count, nonce) {
  return createHash('sha256').update(DOMAIN + incident + '\n' + head + '\n' + count + '\n' + nonce + '\n').digest('hex');
}
// Process-local registry. External anchor authenticity remains a caller obligation.
export function createRecoveryChallengeRegistry() {
  const records = new Map();
  return Object.freeze({
    register(directory, history, count, head, incident) {
      hex(incident);
      if (records.size >= MAX) throw new Error('Recovery challenge registry full');
      if (!Array.isArray(history) || history.length > MAX) throw new Error('Invalid history');
      const ids = [];
      const length = history.length;
      for (let i = 0; i < length; i++) {
        const d = Object.getOwnPropertyDescriptor(history, String(i));
        if (!d || !Object.hasOwn(d, 'value')) throw new Error('Invalid history entry');
        ids.push(hex(d.value));
      }
      verifyQuarantineHistory(directory, ids, count, head);
      if (!ids.includes(incident)) throw new Error('Incident absent from anchored history');
      readGovernanceQuarantine(directory, incident);
      const nonce = randomBytes(32).toString('hex');
      const id = commitment(incident, head, count, nonce);
      if (records.has(id)) throw new Error('Duplicate recovery challenge');
      const record = Object.freeze({ id, incident, head, count, nonce,
        status: 'REGISTERED', custody: 'UNVERIFIED', recoveryExecution: 'BLOCKED', authorization: 'DENY' });
      records.set(id, record);
      return record;
    },
    read(id) {
      const record = records.get(hex(id));
      if (!record) throw new Error('Unknown recovery challenge');
      if (commitment(record.incident, record.head, record.count, record.nonce) !== id)
        throw new Error('Recovery challenge commitment mismatch');
      return record;
    }
  });
}
