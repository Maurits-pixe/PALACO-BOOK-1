// Phase 226: durable single-use marker; no recovery authority.
import { openSync, closeSync, writeFileSync, fsyncSync, realpathSync, mkdtempSync, linkSync, rmSync, constants, fstatSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
function hex(v) {
  if (typeof v !== 'string' || v.length !== 64 || !/^[0-9a-f]{64}$/.test(v)) throw new Error('Invalid challenge id');
  return v;
}
function marker(id) { return 'PALACO-BOOK1-RECOVERY-SPENT-V1\n' + hex(id) + '\n'; }
function receipt(id) {
  return Object.freeze({ id, digest: createHash('sha256').update(marker(id)).digest('hex'),
    status: 'CONSUMED', custody: 'UNVERIFIED', recoveryExecution: 'BLOCKED', authorization: 'DENY' });
}
// Trusted directory and genuine phase-225 registry required. A failed publication
// can leave a spent marker; never remove it automatically or retry recovery.
export function consumeRecoveryChallenge(directory, registry, id) {
  hex(id);
  const record = registry.read(id);
  if (record.id !== id || record.status !== 'REGISTERED' || record.authorization !== 'DENY' ||
      record.recoveryExecution !== 'BLOCKED') throw new Error('Invalid registered challenge');
  const root = realpathSync(directory);
  const staging = mkdtempSync(join(root, '.palaco-spent-'));
  const temp = join(staging, 'marker');
  try {
    const fd = openSync(temp, 'wx', 0o600);
    try { writeFileSync(fd, marker(id), 'utf8'); fsyncSync(fd); }
    finally { closeSync(fd); }
    linkSync(temp, join(root, id + '.spent'));
    const dir = openSync(root, constants.O_RDONLY | constants.O_DIRECTORY);
    try { fsyncSync(dir); } finally { closeSync(dir); }
    return receipt(id);
  } finally { rmSync(staging, { recursive: true, force: true }); }
}
export function readConsumedRecoveryChallenge(directory, id) {
  const expected = Buffer.from(marker(id), 'utf8');
  if (typeof constants.O_NOFOLLOW !== 'number' || typeof constants.O_NONBLOCK !== 'number')
    throw new Error('Unsupported marker inspection');
  const fd = openSync(join(realpathSync(directory), id + '.spent'),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.size !== expected.length) throw new Error('Invalid spent marker');
    const buf = Buffer.alloc(expected.length + 1);
    let used = 0;
    while (used < buf.length) {
      const n = readSync(fd, buf, used, buf.length - used, null);
      if (!n) break;
      used += n;
    }
    const after = fstatSync(fd);
    if (used !== expected.length || !buf.subarray(0, used).equals(expected) ||
        before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs)
      throw new Error('Invalid spent marker');
    return receipt(id);
  } finally { closeSync(fd); }
}
