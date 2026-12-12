import test from 'node:test';
import assert from 'node:assert/strict';
import { planTestFiles, validateTestDirectory, captureTestRootIdentity, verifyTestRootIdentity, recordTestTreeDirectoryIdentity, verifyTestTreeDirectoryIdentities, recordTestTreeFileIdentity, verifyTestTreeFileIdentities, verifyUniqueTestTreeInodes, validateTestFileTypes, validateTrackedTestInventory, validateTestInventorySnapshot, validateNestedFilesystemTests, validateTestTreeEntryName, hasUnpairedUtf16Surrogate, validateTestTreePathLength, hasNonportableTestTreePathComponent, hasAmbiguousTestTreeSeparators, validateTestTreeEntryShape, validateTestTreeStatType, verifyCleanTestSources, verifyCheckoutHead, verifyNoUntrackedSecuritySources, validateSecuritySourceTypes, captureSecuritySourceIdentities, verifySecuritySourceIdentities, captureSecurityDirectoryIdentities, verifySecurityDirectoryIdentities, SECURITY_DIRECTORY_PATHS, validateDependencyManifestTypes, captureDependencyManifestIdentities, verifyDependencyManifestIdentities, captureMandatoryTestIdentities, verifyMandatoryTestIdentities, DEPENDENCY_MANIFEST_PATHS, TEST_INTEGRITY_PATHS, SECURITY_SOURCE_PATHS, TEST_TIMEOUT_MS } from '../scripts/run-tests-bounded.mjs';

test('discovers every JS and TS test file, sorted without filtering permitted suites', () => {
  const files = planTestFiles(['z.test.ts', 'README.md', 'b.test.mjs', 'a.test.mjs']);
  assert.deepEqual(files.map((item) => item.name), ['a.test.mjs', 'b.test.mjs', 'z.test.ts']);
  assert.deepEqual(files[0].args, ['--test', 'tests/a.test.mjs']);
  assert.deepEqual(files[2].args, ['--import', 'tsx', '--test', 'tests/z.test.ts']);
});

test('refuses missing language suites and does not treat arbitrary files as tests', () => {
  assert.throws(() => planTestFiles(['only.test.mjs']), /Both JS and TS/);
  assert.throws(() => planTestFiles(['only.test.ts']), /Both JS and TS/);
  assert.throws(() => planTestFiles(['ignore.ts', 'foo.test.mjs.bak']), /Both JS and TS/);
});

test('test execution remains explicitly bounded', () => {
  assert.ok(TEST_TIMEOUT_MS > 0);
  assert.ok(TEST_TIMEOUT_MS <= 120_000);
});

test('refuses symlink or directory entries impersonating mandatory test files', () => {
  const planned = planTestFiles(['ok.test.mjs', 'ok.test.ts']);
  const regular = { isFile: () => true, isSymbolicLink: () => false, nlink: 1 };
  assert.doesNotThrow(() => validateTestFileTypes(planned, () => regular));
  assert.throws(() => validateTestFileTypes(planned, (name) =>
    name.endsWith('.test.ts')
      ? { isFile: () => false, isSymbolicLink: () => true }
      : regular), /not a regular file/);
  assert.throws(() => validateTestFileTypes(planned, () =>
    ({ isFile: () => false, isSymbolicLink: () => false })), /not a regular file/);
  assert.throws(() => validateTestFileTypes(planned, () => null), /not a regular file/);
});

test('refuses symlinked or non-directory test roots', () => {
  const dir = { isDirectory: () => true, isSymbolicLink: () => false };
  assert.doesNotThrow(() => validateTestDirectory(dir));
  assert.throws(() => validateTestDirectory({
    isDirectory: () => true, isSymbolicLink: () => true,
  }), /not a regular directory/);
  assert.throws(() => validateTestDirectory({
    isDirectory: () => false, isSymbolicLink: () => false,
  }), /not a regular directory/);
  assert.throws(() => validateTestDirectory(null), /not a regular directory/);
});

test('Git index test inventory must exactly match filesystem discovery', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const tracked = ['tests/beta.test.ts', 'README.md', 'tests/alpha.test.mjs'];
  assert.doesNotThrow(() => validateTrackedTestInventory(planned, tracked));
  assert.doesNotThrow(() => validateTrackedTestInventory(planned, tracked.slice().reverse()));
  assert.throws(() => validateTrackedTestInventory(planned, ['tests/alpha.test.mjs']),
    /differ from tracked/);
  assert.throws(() => validateTrackedTestInventory(planned,
    [...tracked, 'tests/extra.test.mjs']), /differ from tracked/);
  assert.throws(() => validateTrackedTestInventory(planned,
    ['tests/alpha.test.mjs', 'tests/alpha.test.mjs', 'tests/beta.test.ts']),
    /differ from tracked/);
  assert.throws(() => validateTrackedTestInventory(planned, null),
    /inventory is unavailable/);
  assert.throws(() => validateTrackedTestInventory(planned, ['tests/alpha.test.mjs', null]),
    /inventory is unavailable/);
  assert.throws(() => validateTrackedTestInventory(planned, []),
    /differ from tracked/);
});

test('tracked inventory recognizes only direct JS/TS test paths', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const indexed = [
    'tests/alpha.test.mjs',
    'tests/beta.test.ts',
    'tests/ignore.test.mjs.bak',
    'tests/spec.test.ts/child',
    'tests/not-a-test.ts',
  ];
  assert.doesNotThrow(() => validateTrackedTestInventory(planned, indexed));
  assert.throws(() => validateTrackedTestInventory(planned,
    ['tests/alpha.test.mjs', 'tests/nested/beta.test.ts']),
    /Nested tracked test files are not approved/);
  assert.throws(() => validateTrackedTestInventory(planned,
    [...indexed, 'tests/deep/more/hidden.test.mjs']),
    /Nested tracked test files are not approved/);
});

test('tracked test source verification fails closed on drift and Git errors', () => {
  assert.doesNotThrow(() => verifyCleanTestSources({ status: 0, signal: null, error: null }));
  assert.throws(() => verifyCleanTestSources({ status: 1, signal: null, error: null }),
    /differ from checkout HEAD/);
  assert.throws(() => verifyCleanTestSources({ status: 128, signal: null, error: null }),
    /Git check failed/);
  assert.throws(() => verifyCleanTestSources({ status: null, signal: 'SIGKILL' }),
    /Git check failed/);
  assert.throws(() => verifyCleanTestSources({ status: null, error: { code: 'ETIMEDOUT' } }),
    /Git check failed/);
  assert.throws(() => verifyCleanTestSources(null), /Git check failed/);
});

test('test integrity scope covers tracked security scripts and all workflows', () => {
  assert.deepEqual([...TEST_INTEGRITY_PATHS], [
    'tests',
    'scripts',
    'package.json',
    'package-lock.json',
    '.github/workflows',
  ]);
  assert.ok(Object.isFrozen(TEST_INTEGRITY_PATHS));
  assert.equal(new Set(TEST_INTEGRITY_PATHS).size, TEST_INTEGRITY_PATHS.length);
});

test('Git checkout identity is immutable during mandatory tests', () => {
  const original = 'a'.repeat(40);
  const alternate = 'b'.repeat(40);
  assert.doesNotThrow(() => verifyCheckoutHead(original, original));
  assert.throws(() => verifyCheckoutHead(original, alternate), /HEAD changed/);
  assert.throws(() => verifyCheckoutHead(original, ''), /HEAD changed/);
  assert.throws(() => verifyCheckoutHead('invalid', 'invalid'), /valid commit identity/);
  assert.throws(() => verifyCheckoutHead('', ''), /valid commit identity/);
  const sha256 = 'c'.repeat(64);
  assert.doesNotThrow(() => verifyCheckoutHead(sha256, sha256));
});

test('test inventory snapshot rejects additions, removals and Git-index drift', () => {
  const original = ['alpha.test.mjs', 'beta.test.ts'];
  const planned = planTestFiles(original);
  const tracked = ['tests/alpha.test.mjs', 'tests/beta.test.ts'];
  assert.doesNotThrow(() => validateTestInventorySnapshot(planned,
    original.slice().reverse(), tracked.slice().reverse()));
  assert.throws(() => validateTestInventorySnapshot(planned,
    [...original, 'injected.test.mjs'], tracked), /inventory changed/);
  assert.throws(() => validateTestInventorySnapshot(planned,
    ['alpha.test.mjs'], tracked), /Both JS and TS/);
  assert.throws(() => validateTestInventorySnapshot(planned,
    original, [...tracked, 'tests/added.test.mjs']), /differ from tracked/);
  assert.throws(() => validateTestInventorySnapshot(planned,
    original, ['tests/alpha.test.mjs']), /differ from tracked/);
  assert.throws(() => validateTestInventorySnapshot(planned,
    original, [...tracked, 'tests/nested/hidden.test.ts']), /Nested tracked/);
});

test('nested filesystem scanner rejects untracked tests even below real subfolders', () => {
  const dir = (name) => ({ name, isDirectory: () => true, isFile: () => false });
  const file = (name) => ({ name, isDirectory: () => false, isFile: () => true });
  const tree = {
    '/test-root': [file('alpha.test.mjs'), dir('fixtures')],
    '/test-root/fixtures': [file('notes.json'), dir('deeper')],
    '/test-root/fixtures/deeper': [file('hidden.test.ts')],
  };
  const scan = (path) => tree[path] ?? [];
  assert.throws(() => validateNestedFilesystemTests('/test-root', scan),
    /Nested filesystem test files/);
  tree['/test-root/fixtures/deeper'] = [file('safe.json')];
  assert.doesNotThrow(() => validateNestedFilesystemTests('/test-root', scan));
  tree['/test-root/fixtures'] = [file('unexpected.test.mjs')];
  assert.throws(() => validateNestedFilesystemTests('/test-root', scan),
    /Nested filesystem test files/);
});

test('nested filesystem scanner rejects symlinked directories and files', () => {
  const symlink = (name) => ({
    name, isDirectory: () => false, isFile: () => false, isSymbolicLink: () => true,
  });
  for (const name of ['external', 'hidden.test.ts']) {
    let visited = 0;
    assert.throws(() => validateNestedFilesystemTests('/test-root', () => {
      visited += 1;
      return [symlink(name)];
    }), /Symbolic links under tests are not approved/);
    assert.equal(visited, 1);
  }
});

test('nested filesystem scanner bounds enumeration', () => {
  const many = Array.from({ length: 10001 }, (_, i) =>
    ({ name: 'fixture-' + i, isDirectory: () => false, isFile: () => true }));
  assert.throws(() => validateNestedFilesystemTests('/test-root', () => many),
    /entry limit/);
});

test('nested filesystem scanner accepts ordinary non-symlink fixtures', () => {
  const fixtures = [
    { name: 'fixture.json', isDirectory: () => false, isFile: () => true, isSymbolicLink: () => false },
    { name: 'folder', isDirectory: () => true, isFile: () => false, isSymbolicLink: () => false },
  ];
  let calls = 0;
  assert.doesNotThrow(() => validateNestedFilesystemTests('/test-root', () => {
    calls += 1;
    return calls === 1 ? fixtures : [];
  }));
  assert.equal(calls, 2);
});

test('nested filesystem scanner rejects nonregular special entries', () => {
  for (const entry of [
    { name: 'pipe', isDirectory: () => false, isFile: () => false, isFIFO: () => true },
    { name: 'socket', isDirectory: () => false, isFile: () => false, isSocket: () => true },
    { name: 'device', isDirectory: () => false, isFile: () => false },
  ]) {
    assert.throws(() => validateNestedFilesystemTests('/test-root', () => [entry]),
      /Special filesystem entries under tests are not approved/);
  }
  // An incomplete Dirent must fail at the earlier metadata boundary.
  assert.throws(() => validateNestedFilesystemTests('/test-root',
    () => [{ name: 'untyped', isDirectory: () => false }]),
    /Invalid test-tree directory entry type metadata/);
});

test('mandatory test files reject hardlinks and missing link count', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const file = (nlink) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink,
  });
  assert.doesNotThrow(() => validateTestFileTypes(planned, () => file(1)));
  for (const count of [0, 2, 3, undefined, null]) {
    assert.throws(() => validateTestFileTypes(planned, () => file(count)),
      /exactly one hard link/);
  }
  assert.throws(() => validateTestFileTypes(planned, (name) =>
    file(name.endsWith('.test.ts') ? 2 : 1)), /exactly one hard link/);
});

test('recursive test scanner checks hard links of regular fixture files', () => {
  const file = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const entries = (directory) => directory === '/root'
    ? [file('sample.json'), file('alpha.test.mjs')] : [];
  const stat = (nlink) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink,
  });
  const inspected = [];
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    entries, (path) => { inspected.push(path); return stat(1); }));
  assert.deepEqual(inspected, ['/root/sample.json', '/root/alpha.test.mjs']);
  for (const count of [0, 2, undefined, null]) {
    assert.throws(() => validateNestedFilesystemTests('/root',
      entries, () => stat(count)), /exactly one hard link/);
  }
  assert.throws(() => validateNestedFilesystemTests('/root',
    entries, () => ({
      isFile: () => false, isSymbolicLink: () => false, nlink: 1,
    })), /exactly one hard link/);
});

test('lockfile and workflow-directory policy remain in HEAD integrity scope', () => {
  assert.ok(TEST_INTEGRITY_PATHS.includes('package-lock.json'));
  assert.ok(TEST_INTEGRITY_PATHS.includes('.github/workflows'));
  assert.ok(TEST_INTEGRITY_PATHS.includes('scripts'));
  assert.equal(TEST_INTEGRITY_PATHS.includes('.github/workflows/ci.yml'), false);
  assert.equal(TEST_INTEGRITY_PATHS.includes('scripts/run-tests-bounded.mjs'), false);
});

test('untracked security scripts and workflows fail closed', () => {
  assert.deepEqual([...SECURITY_SOURCE_PATHS],
    ['scripts', '.github/workflows']);
  assert.ok(Object.isFrozen(SECURITY_SOURCE_PATHS));
  assert.doesNotThrow(() => verifyNoUntrackedSecuritySources(''));
  for (const output of [
    'scripts/injected.mjs\0',
    '.github/workflows/bypass.yml\0',
    'scripts/ignored-cache/\0',
    'scripts/unexpected.mjs',
    null,
    undefined,
  ]) {
    assert.throws(() => verifyNoUntrackedSecuritySources(output),
      /Untracked security scripts or workflows/);
  }
});

test('tracked security source types refuse links and redirected parents', () => {
  const paths = ['scripts/safety.mjs', '.github/workflows/ci.yml'];
  const dir = { isDirectory: () => true, isSymbolicLink: () => false };
  const regular = { isFile: () => true, isSymbolicLink: () => false, nlink: 1 };
  const inspect = (path) => paths.includes(path) ? regular : dir;
  assert.doesNotThrow(() => validateSecuritySourceTypes(paths, inspect));
  for (const count of [0, 2, undefined]) {
    assert.throws(() => validateSecuritySourceTypes(paths, (path) =>
      paths.includes(path) ? { ...regular, nlink: count } : dir),
    /singly linked regular file/);
  }
  assert.throws(() => validateSecuritySourceTypes(paths, (path) =>
    path === '.github' ? { isDirectory: () => true, isSymbolicLink: () => true }
      : inspect(path)), /regular directory/);
  assert.throws(() => validateSecuritySourceTypes(paths, (path) =>
    path === 'scripts/safety.mjs'
      ? { isFile: () => true, isSymbolicLink: () => true, nlink: 1 }
      : inspect(path)), /singly linked regular file/);
  assert.throws(() => validateSecuritySourceTypes(paths, (path) =>
    path === 'scripts/safety.mjs'
      ? { isFile: () => false, isSymbolicLink: () => false, nlink: 1 }
      : inspect(path)), /singly linked regular file/);
});

test('tracked security source inventory fails closed on unsafe path input', () => {
  const inspect = () => { throw new Error('Unexpected inspection'); };
  for (const paths of [[], null, ['scripts/../escape.mjs'],
    ['outside/file.mjs'], ['scripts//bad.mjs'], [null]]) {
    assert.throws(() => validateSecuritySourceTypes(paths, inspect),
      /inventory unavailable|Invalid tracked security source path/);
  }
});

test('dependency manifests must be singly linked regular files', () => {
  assert.deepEqual([...DEPENDENCY_MANIFEST_PATHS],
    ['package.json', 'package-lock.json']);
  assert.ok(Object.isFrozen(DEPENDENCY_MANIFEST_PATHS));
  const ordinary = { isFile: () => true, isSymbolicLink: () => false, nlink: 1 };
  assert.doesNotThrow(() => validateDependencyManifestTypes(() => ordinary));
  for (const invalid of [
    null,
    { isFile: () => false, isSymbolicLink: () => false, nlink: 1 },
    { isFile: () => true, isSymbolicLink: () => true, nlink: 1 },
    { isFile: () => true, isSymbolicLink: () => false, nlink: 2 },
    { isFile: () => true, isSymbolicLink: () => false, nlink: undefined },
  ]) {
    assert.throws(() => validateDependencyManifestTypes((path) =>
      path === 'package-lock.json' ? invalid : ordinary),
    /Dependency manifest is not a singly linked regular file: package-lock.json/);
  }
});

test('recursive scan rejects a swapped directory before reading it', () => {
  const folder = { name: 'fixtures', isDirectory: () => true, isFile: () => false };
  const tree = (directory) => directory === '/root' ? [folder] : [];
  const directory = {
    isDirectory: () => true, isSymbolicLink: () => false,
  };
  const unsafeLink = {
    isDirectory: () => true, isSymbolicLink: () => true,
  };
  const unsafeFile = {
    isDirectory: () => false, isSymbolicLink: () => false,
  };
  let reads = 0;
  const readEntries = (path) => { reads += 1; return tree(path); };
  assert.doesNotThrow(() => validateNestedFilesystemTests(
    '/root', readEntries, null, () => directory));
  assert.equal(reads, 2);
  for (const invalid of [unsafeLink, unsafeFile, null]) {
    reads = 0;
    assert.throws(() => validateNestedFilesystemTests(
      '/root', readEntries, null,
      (path) => path === '/root' ? directory : invalid),
    /directory became an unsafe filesystem entry|Invalid test-tree filesystem type metadata/);
    assert.equal(reads, 1);
  }
});

test('recursive scan rejects an unsafe test root before enumeration', () => {
  let reads = 0;
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => { reads += 1; return []; }, null,
    () => ({ isDirectory: () => true, isSymbolicLink: () => true })),
  /directory became an unsafe filesystem entry/);
  assert.equal(reads, 0);
});

test('mandatory test inode identity stays stable across suite checkpoints', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const stat = (ino, dev = 15) => ({
    isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, ino, dev,
  });
  const original = (name) => stat(name === 'alpha.test.mjs' ? 100 : 200);
  const baseline = captureMandatoryTestIdentities(planned, original);
  assert.deepEqual([...baseline.keys()], ['alpha.test.mjs', 'beta.test.ts']);
  assert.doesNotThrow(() => verifyMandatoryTestIdentities(planned, original, baseline));
  assert.throws(() => verifyMandatoryTestIdentities(planned,
    (name) => name === 'alpha.test.mjs' ? stat(101) : original(name), baseline),
  /identity changed: alpha.test.mjs/);
  assert.throws(() => verifyMandatoryTestIdentities(planned,
    (name) => name === 'beta.test.ts' ? stat(200, 16) : original(name), baseline),
  /identity changed: beta.test.ts/);
  assert.throws(() => verifyMandatoryTestIdentities(planned, original, new Map()),
    /identity inventory changed/);
  assert.throws(() => verifyMandatoryTestIdentities(planned,
    () => null, baseline), /identity changed/);
});

test('mandatory test identity capture rejects missing and malformed inode metadata', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const good = {
    isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 15, ino: 42,
  };
  for (const bad of [
    null,
    { ...good, ino: 0 },
    { ...good, ino: undefined },
    { ...good, ino: Number.MAX_SAFE_INTEGER + 1 },
    { ...good, dev: -1 },
    { ...good, isSymbolicLink: () => true },
    { ...good, nlink: 2 },
  ]) {
    assert.throws(() => captureMandatoryTestIdentities(planned,
      (name) => name === 'alpha.test.mjs' ? bad : good),
    /Cannot pin mandatory test file identity/);
  }
});

test('dependency manifest inode identities stay stable across suite checks', () => {
  const stat = (dev, ino) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink: 1, dev, ino,
  });
  const original = (path) => path === 'package.json' ? stat(11, 210) : stat(11, 211);
  const baseline = captureDependencyManifestIdentities(original);
  assert.deepEqual([...baseline.keys()], ['package.json', 'package-lock.json']);
  assert.doesNotThrow(() => verifyDependencyManifestIdentities(original, baseline));
  assert.throws(() => verifyDependencyManifestIdentities(
    (path) => path === 'package.json' ? stat(11, 212) : original(path),
    baseline), /identity changed: package.json/);
  assert.throws(() => verifyDependencyManifestIdentities(
    (path) => path === 'package-lock.json' ? stat(12, 211) : original(path),
    baseline), /identity changed: package-lock.json/);
  assert.throws(() => verifyDependencyManifestIdentities(original, new Map()),
    /identity inventory changed/);
});

test('dependency identity capture rejects missing and unsafe inode metadata', () => {
  const good = {
    isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 11, ino: 211,
  };
  for (const invalid of [
    null,
    { ...good, dev: -1 },
    { ...good, ino: 0 },
    { ...good, ino: undefined },
    { ...good, ino: Number.MAX_SAFE_INTEGER + 1 },
    { ...good, nlink: 2 },
    { ...good, isSymbolicLink: () => true },
    { ...good, isFile: () => false },
  ]) {
    assert.throws(() => captureDependencyManifestIdentities((path) =>
      path === 'package-lock.json' ? invalid : good),
    /Cannot pin dependency manifest identity: package-lock.json/);
  }
});

test('tracked security sources preserve device and inode identities', () => {
  const paths = ['scripts/check.mjs', '.github/workflows/ci.yml'];
  const directory = { isDirectory: () => true, isSymbolicLink: () => false };
  const stat = (dev, ino) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink: 1, dev, ino,
  });
  const original = (path) => paths.includes(path)
    ? stat(11, path.startsWith('scripts/') ? 100 : 200) : directory;
  const baseline = captureSecuritySourceIdentities(paths, original);
  assert.deepEqual([...baseline.keys()], paths);
  assert.doesNotThrow(() => verifySecuritySourceIdentities(paths, original, baseline));
  assert.throws(() => verifySecuritySourceIdentities(paths, (path) =>
    path === 'scripts/check.mjs' ? stat(11, 101) : original(path), baseline),
  /identity changed: scripts\/check.mjs/);
  assert.throws(() => verifySecuritySourceIdentities(paths, (path) =>
    path === '.github/workflows/ci.yml' ? stat(12, 200) : original(path), baseline),
  /identity changed: .github\/workflows\/ci.yml/);
  assert.throws(() => verifySecuritySourceIdentities(paths.slice(0, 1),
    original, baseline), /identity inventory changed/);
  assert.throws(() => verifySecuritySourceIdentities(
    [...paths, 'scripts/other.mjs'],
    (path) => path === 'scripts/other.mjs' ? stat(11, 300) : original(path),
    baseline), /identity inventory changed/);
});

test('tracked security source identity capture rejects invalid metadata and duplicate paths', () => {
  const path = 'scripts/check.mjs';
  const base = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 12, ino: 101 };
  const dir = { isDirectory: () => true, isSymbolicLink: () => false };
  const get = (metadata) => (name) => name === path ? metadata : dir;
  for (const invalid of [
    { ...base, ino: 0 },
    { ...base, ino: undefined },
    { ...base, dev: -1 },
    { ...base, dev: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    assert.throws(() => captureSecuritySourceIdentities([path], get(invalid)),
      /Cannot pin tracked security source identity/);
  }
  assert.throws(() => captureSecuritySourceIdentities([path, path], get(base)),
    /identity inventory has duplicates/);
});

test('security policy directory identity is stable across test checkpoints', () => {
  assert.deepEqual([...SECURITY_DIRECTORY_PATHS],
    ['scripts', '.github', '.github/workflows']);
  assert.ok(Object.isFrozen(SECURITY_DIRECTORY_PATHS));
  const baselineStat = (path) => ({
    isDirectory: () => true, isSymbolicLink: () => false,
    dev: 7, ino: path === 'scripts' ? 100 : path === '.github' ? 200 : 300,
  });
  const pinned = captureSecurityDirectoryIdentities(baselineStat);
  assert.doesNotThrow(() => verifySecurityDirectoryIdentities(baselineStat, pinned));
  for (const path of SECURITY_DIRECTORY_PATHS) {
    assert.throws(() => verifySecurityDirectoryIdentities((current) =>
      current === path ? { ...baselineStat(current), ino: 999 } : baselineStat(current),
      pinned), /Security directory identity changed/);
    assert.throws(() => verifySecurityDirectoryIdentities((current) =>
      current === path ? { ...baselineStat(current), dev: 8 } : baselineStat(current),
      pinned), /Security directory identity changed/);
  }
  assert.throws(() => verifySecurityDirectoryIdentities(baselineStat, new Map()),
    /directory identity inventory changed/);
});

test('security directory pin refuses symlinks, non-directories and invalid identities', () => {
  const valid = { isDirectory: () => true, isSymbolicLink: () => false,
    dev: 7, ino: 100 };
  for (const invalid of [
    null,
    { ...valid, isDirectory: () => false },
    { ...valid, isSymbolicLink: () => true },
    { ...valid, dev: -1 },
    { ...valid, ino: 0 },
    { ...valid, ino: undefined },
    { ...valid, ino: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    assert.throws(() => captureSecurityDirectoryIdentities((path) =>
      path === '.github/workflows' ? invalid : valid),
      /Cannot pin security directory identity/);
  }
});

test('test root device and inode remain pinned across test checkpoints', () => {
  const stat = (dev, ino) => ({
    isDirectory: () => true, isSymbolicLink: () => false, dev, ino,
  });
  const pinned = captureTestRootIdentity(stat(12, 144));
  assert.deepEqual(pinned, { dev: 12, ino: 144 });
  assert.ok(Object.isFrozen(pinned));
  assert.doesNotThrow(() => verifyTestRootIdentity(stat(12, 144), pinned));
  assert.throws(() => verifyTestRootIdentity(stat(13, 144), pinned),
    /Tests root identity changed/);
  assert.throws(() => verifyTestRootIdentity(stat(12, 145), pinned),
    /Tests root identity changed/);
  assert.throws(() => verifyTestRootIdentity(stat(12, 144), null),
    /Tests root identity changed/);
});

test('test root identity guard rejects invalid and redirected roots', () => {
  const normal = {
    isDirectory: () => true, isSymbolicLink: () => false, dev: 12, ino: 144,
  };
  const expected = captureTestRootIdentity(normal);
  for (const invalid of [
    { ...normal, dev: -1 },
    { ...normal, ino: 0 },
    { ...normal, dev: undefined },
    { ...normal, ino: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    assert.throws(() => captureTestRootIdentity(invalid),
      /Cannot pin tests root identity/);
  }
  assert.throws(() => captureTestRootIdentity({
    ...normal, isSymbolicLink: () => true,
  }), /Tests root is not a regular directory/);
  assert.throws(() => verifyTestRootIdentity({
    ...normal, isDirectory: () => false,
  }, expected), /Tests root is not a regular directory/);
});

test('nested test directory identity helpers are exported', () => {
  assert.equal(typeof recordTestTreeDirectoryIdentity, 'function');
  assert.equal(typeof verifyTestTreeDirectoryIdentities, 'function');
});

test('nested fixture directories retain their physical identities', () => {
  const valid = (dev, ino) => ({
    isDirectory: () => true, isSymbolicLink: () => false, dev, ino,
  });
  const original = new Map();
  recordTestTreeDirectoryIdentity(original, '/root', valid(7, 100));
  recordTestTreeDirectoryIdentity(original, '/root/fixtures', valid(7, 101));
  const identical = new Map();
  recordTestTreeDirectoryIdentity(identical, '/root', valid(7, 100));
  recordTestTreeDirectoryIdentity(identical, '/root/fixtures', valid(7, 101));
  assert.doesNotThrow(() => verifyTestTreeDirectoryIdentities(original, identical));
  const swapped = new Map(identical);
  swapped.set('/root/fixtures', { dev: 7, ino: 999 });
  assert.throws(() => verifyTestTreeDirectoryIdentities(original, swapped),
    /Test-tree directory identity changed: \/root\/fixtures/);
  const added = new Map(identical);
  added.set('/root/new', { dev: 7, ino: 103 });
  assert.throws(() => verifyTestTreeDirectoryIdentities(original, added),
    /directory identity inventory changed/);
  assert.throws(() => verifyTestTreeDirectoryIdentities(original, new Map()),
    /directory identity inventory changed/);
});

test('test-tree identity capture rejects duplicate, unsafe and malformed directories', () => {
  const dir = (dev, ino) => ({
    isDirectory: () => true, isSymbolicLink: () => false, dev, ino,
  });
  const original = new Map();
  recordTestTreeDirectoryIdentity(original, '/root', dir(7, 100));
  assert.throws(() => recordTestTreeDirectoryIdentity(original, '/root', dir(7, 100)),
    /Cannot pin test-tree directory identity/);
  for (const invalid of [
    null, dir(-1, 100), dir(7, 0), dir(7, undefined),
    { ...dir(7, 100), isSymbolicLink: () => true },
    { ...dir(7, 100), isDirectory: () => false },
  ]) {
    assert.throws(() => recordTestTreeDirectoryIdentity(new Map(), '/root', invalid),
      /Cannot pin test-tree directory identity/);
  }
});

test('recursive scanner exposes every regular file to the identity recorder', () => {
  const fixtures = [
    { name: 'data.json', isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false },
  ];
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 5, ino: 11 };
  const directories = { isDirectory: () => true, isSymbolicLink: () => false };
  const files = new Map();
  validateNestedFilesystemTests('/root', () => fixtures, () => stat,
    () => directories, null,
    (path, metadata) => recordTestTreeFileIdentity(files, path, metadata));
  assert.deepEqual([...files.keys()], ['/root/data.json']);
  assert.deepEqual(files.get('/root/data.json'), { dev: 5, ino: 11 });
});

test('test-tree regular file snapshot detects replacements and inventory drift', () => {
  const valid = (dev, ino) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink: 1, dev, ino,
  });
  const expected = new Map();
  recordTestTreeFileIdentity(expected, '/root/fixture.json', valid(3, 10));
  recordTestTreeFileIdentity(expected, '/root/case.test.mjs', valid(3, 11));
  const observed = new Map(expected);
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(expected, observed));
  observed.set('/root/fixture.json', { dev: 3, ino: 99 });
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed),
    /Test-tree file identity changed: \/root\/fixture.json/);
  observed.set('/root/fixture.json', { dev: 3, ino: 10 });
  observed.delete('/root/case.test.mjs');
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed),
    /Test-tree file identity inventory changed/);
  observed.set('/root/new.json', { dev: 3, ino: 12 });
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed),
    /Test-tree file identity changed/);
});

test('test-tree file identity recording rejects unsafe metadata and duplicates', () => {
  const file = (dev, ino) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink: 1, dev, ino,
  });
  const existing = new Map();
  recordTestTreeFileIdentity(existing, '/root/data.json', file(3, 11));
  assert.throws(() => recordTestTreeFileIdentity(existing,
    '/root/data.json', file(3, 11)), /Cannot pin test-tree file identity/);
  for (const invalid of [
    null, file(-1, 11), file(3, 0), file(3, undefined),
    { ...file(3, 11), nlink: 2 },
    { ...file(3, 11), isSymbolicLink: () => true },
    { ...file(3, 11), isFile: () => false },
  ]) {
    assert.throws(() => recordTestTreeFileIdentity(
      new Map(), '/root/data.json', invalid), /Cannot pin test-tree file identity/);
  }
});

test('recursive scanner detects directory replacement during enumeration', () => {
  const ordinary = (ino, dev = 3) => ({
    isDirectory: () => true, isSymbolicLink: () => false, dev, ino,
  });
  const dirent = { name: 'fixture.json', isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false };
  const regular = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 3, ino: 99 };
  let inspection = 0;
  let reads = 0;
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => { reads++; return [dirent]; }, () => regular,
    () => { inspection++; return ordinary(11); }));
  assert.equal(inspection, 2);
  assert.equal(reads, 1);
  for (const changed of [ordinary(12), ordinary(11, 4),
    { isDirectory: () => false, isSymbolicLink: () => false, dev: 3, ino: 11 },
    { isDirectory: () => true, isSymbolicLink: () => true, dev: 3, ino: 11 },
    null]) {
    inspection = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [dirent], () => regular,
      () => (++inspection === 1 ? ordinary(11) : changed)),
    /directory identity changed during enumeration|Invalid test-tree filesystem type metadata/);
    assert.equal(inspection, 2);
  }
});

test('recursive scanner rechecks each file after identity recording', () => {
  const file = (ino, dev = 3) => ({
    isFile: () => true, isSymbolicLink: () => false, nlink: 1, dev, ino,
  });
  const dirent = { name: 'data.json', isFile: () => true,
    isDirectory: () => false, isSymbolicLink: () => false };
  let inspected = 0;
  let recorded = 0;
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [dirent], () => { inspected++; return file(11); }, null, null,
    () => { recorded++; }));
  assert.equal(inspected, 2);
  assert.equal(recorded, 1);
  for (const invalid of [
    file(12), file(11, 4), null,
    { ...file(11), isFile: () => false },
    { ...file(11), isSymbolicLink: () => true },
    { ...file(11), nlink: 2 },
  ]) {
    inspected = 0;
    recorded = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [dirent],
      () => (++inspected === 1 ? file(11) : invalid),
      null, null, () => { recorded++; }),
    /Test-tree file identity changed during inspection|Invalid test-tree filesystem type metadata/);
    assert.equal(inspected, 2);
    assert.equal(recorded, 1);
  }
});

test('recursive file inspection fails closed if initial metadata disappears', () => {
  const entry = { name: 'data.json', isFile: () => true,
    isDirectory: () => false, isSymbolicLink: () => false };
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [entry], () => null), /Invalid test-tree filesystem type metadata/);
});

test('recursive scanner refuses malformed names before filesystem inspection', () => {
  const validEntry = (name) => ({
    name, isFile: () => true, isDirectory: () => false,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const badName of [
    '', '.', '..', '../escape', 'part/name', 'part\\name',
    'bad\0name', null, undefined, 7,
  ]) {
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [validEntry(badName)],
      () => { inspected++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(inspected, 0);
  }
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [validEntry('fixture.json')], () => stat));
});

test('recursive scanner rejects duplicate entries in the same folder', () => {
  const entry = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  let inspections = 0;
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [entry('data.json'), entry('data.json')],
    () => { inspections++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
  assert.equal(inspections, 0);
  const seen = new Set();
  assert.doesNotThrow(() => validateTestTreeEntryName('a.json', seen));
  assert.doesNotThrow(() => validateTestTreeEntryName('b.json', seen));
  assert.throws(() => validateTestTreeEntryName('a.json', seen),
    /Invalid or duplicate/);
});

test('recursive scanner refuses incomplete and contradictory Dirent shapes', () => {
  const ordinary = { name: 'data.json', isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false };
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const invalid of [
    { ...ordinary, isDirectory: undefined },
    { ...ordinary, isFile: null },
    { ...ordinary, isSymbolicLink: 'false' },
    { ...ordinary, isDirectory: () => true },
    { ...ordinary, isDirectory: () => 0 },
    { ...ordinary, isFile: () => 'true' },
  ]) {
    let reads = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [invalid], () => { reads++; return stat; }),
    /Invalid test-tree directory entry type metadata|Contradictory test-tree directory entry type metadata/);
    assert.equal(reads, 0);
  }
  assert.deepEqual(validateTestTreeEntryShape(ordinary),
    { directory: false, file: true, symbolicLink: false });
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [ordinary], () => stat));
});

test('unsupported Dirent types still fail closed after shape validation', () => {
  const special = { name: 'socket', isDirectory: () => false,
    isFile: () => false, isSymbolicLink: () => false };
  assert.deepEqual(validateTestTreeEntryShape(special),
    { directory: false, file: false, symbolicLink: false });
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [special]), /Special filesystem entries under tests are not approved/);
});

test('recursive scanner refuses nonboolean symbolic-link classifications', () => {
  const ordinary = { name: 'data.json', isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false };
  for (const invalid of ['false', 0, 1, null, undefined, {}, []]) {
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [{ ...ordinary, isSymbolicLink: () => invalid }],
      () => { inspected++; return null; }),
    /Invalid test-tree symbolic-link type metadata/);
    assert.equal(inspected, 0);
  }
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [{ ...ordinary, isSymbolicLink: () => true }]),
  /Symbolic links under tests are not approved/);
  assert.deepEqual(validateTestTreeEntryShape({
    name: 'legacy.json', isDirectory: () => false, isFile: () => true,
  }), { directory: false, file: true, symbolicLink: false });
});

test('recursive lstat validator rejects nonboolean kind and symlink results', () => {
  const file = { isFile: () => true, isSymbolicLink: () => false };
  const directory = { isDirectory: () => true, isSymbolicLink: () => false };
  assert.equal(validateTestTreeStatType(file, 'file'), true);
  assert.equal(validateTestTreeStatType(directory, 'directory'), true);
  assert.equal(validateTestTreeStatType({
    ...file, isSymbolicLink: () => true,
  }, 'file'), false);
  assert.equal(validateTestTreeStatType({
    ...directory, isDirectory: () => false,
  }, 'directory'), false);
  for (const bad of [null, {}, { ...file, isFile: () => 'true' },
    { ...file, isSymbolicLink: () => 0 },
    { ...file, isSymbolicLink: undefined }]) {
    assert.throws(() => validateTestTreeStatType(bad, 'file'),
      /Invalid test-tree filesystem type metadata/);
  }
  for (const bad of [
    { ...directory, isDirectory: () => 1 },
    { ...directory, isSymbolicLink: () => 'false' },
    { ...directory, isSymbolicLink: null },
  ]) {
    assert.throws(() => validateTestTreeStatType(bad, 'directory'),
      /Invalid test-tree filesystem type metadata/);
  }
  assert.throws(() => validateTestTreeStatType(file, 'unknown'),
    /Invalid test-tree filesystem type metadata/);
});

test('recursive lstat scanner rejects ambiguous actual file and directory types', () => {
  const entry = { name: 'fixture.json', isFile: () => true,
    isDirectory: () => false, isSymbolicLink: () => false };
  const dir = { isDirectory: () => true, isSymbolicLink: () => false,
    dev: 1, ino: 11 };
  const file = { isFile: () => true, isSymbolicLink: () => false,
    dev: 1, ino: 12, nlink: 1 };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry],
    () => ({ ...file, isFile: () => 1 }), () => dir),
  /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry],
    () => file, () => ({ ...dir, isSymbolicLink: () => 0 })),
  /Invalid test-tree filesystem type metadata/);
});

test('recursive scanner distinguishes missing lstat from unsafe but well-typed entries', () => {
  const ordinary = { name: 'data.json', isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false };
  const stat = (isFile, linked, nlink) => ({
    isFile: () => isFile, isSymbolicLink: () => linked, nlink,
  });
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [ordinary], () => null),
    /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [ordinary], () => stat(false, false, 1)),
    /Test-tree regular file must have exactly one hard link/);
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [ordinary], () => stat(true, false, 2)),
    /Test-tree regular file must have exactly one hard link/);
});

test('recursive lstat validator rejects contradictory file and directory types', () => {
  const stat = (isFile, isDirectory) => ({
    isFile: () => isFile, isDirectory: () => isDirectory,
    isSymbolicLink: () => false,
  });
  assert.equal(validateTestTreeStatType(stat(true, false), 'file'), true);
  assert.equal(validateTestTreeStatType(stat(false, true), 'directory'), true);
  for (const kind of ['file', 'directory']) {
    assert.throws(() => validateTestTreeStatType(stat(true, true), kind),
      /Contradictory test-tree filesystem type metadata/);
    const opposite = kind === 'file' ? 'isDirectory' : 'isFile';
    assert.throws(() => validateTestTreeStatType({
      ...stat(true, false), [opposite]: () => 'false',
    }, kind), /Contradictory test-tree filesystem type metadata/);
    assert.throws(() => validateTestTreeStatType({
      ...stat(true, false), [opposite]: null,
    }, kind), /Invalid test-tree filesystem type metadata/);
  }
  // Existing synthetic test fixtures with one type predicate are valid.
  assert.equal(validateTestTreeStatType({
    isFile: () => true, isSymbolicLink: () => false,
  }, 'file'), true);
});

test('recursive scanner refuses a file that also claims to be a directory', () => {
  const entry = { name: 'data.json', isFile: () => true,
    isDirectory: () => false, isSymbolicLink: () => false };
  const stat = { isFile: () => true, isDirectory: () => true,
    isSymbolicLink: () => false, nlink: 1, dev: 1, ino: 11 };
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [entry], () => stat),
    /Contradictory test-tree filesystem type metadata/);
});

test('recursive identity inventory rejects aliases across distinct paths and kinds', () => {
  const identity = (dev, ino) => ({ dev, ino });
  const directories = new Map([
    ['/root', identity(1, 100)], ['/root/nested', identity(1, 101)],
  ]);
  const files = new Map([
    ['/root/fixture.json', identity(1, 102)],
    ['/root/nested/example.json', identity(2, 102)],
  ]);
  assert.doesNotThrow(() => verifyUniqueTestTreeInodes(directories, files));
  assert.doesNotThrow(() => verifyUniqueTestTreeInodes(directories, new Map()));
  const duplicatedDirectory = new Map(directories);
  duplicatedDirectory.set('/root/other', identity(1, 101));
  assert.throws(() => verifyUniqueTestTreeInodes(duplicatedDirectory, files),
    /Test-tree inode alias/);
  const duplicatedFile = new Map(files);
  duplicatedFile.set('/root/another.json', identity(1, 102));
  assert.throws(() => verifyUniqueTestTreeInodes(directories, duplicatedFile),
    /Test-tree inode alias/);
  const crossKindAlias = new Map(files);
  crossKindAlias.set('/root/fixture.json', identity(1, 100));
  assert.throws(() => verifyUniqueTestTreeInodes(directories, crossKindAlias),
    /Test-tree inode alias/);
});

test('recursive inode alias validator fails closed on malformed identity inventory', () => {
  const root = new Map([['/root', { dev: 1, ino: 11 }]]);
  for (const invalid of [null, [], new Map()]) {
    assert.throws(() => verifyUniqueTestTreeInodes(invalid, new Map()),
      /Invalid test-tree identity inventory/);
  }
  assert.throws(() => verifyUniqueTestTreeInodes(root, null),
    /Invalid test-tree identity inventory/);
  for (const invalid of [{ dev: 1, ino: 0 }, { dev: -1, ino: 12 },
    { dev: 1, ino: '12' }, null]) {
    assert.throws(() => verifyUniqueTestTreeInodes(root,
      new Map([['/root/file.json', invalid]])),
    /Invalid test-tree inode identity/);
  }
});

test('recursive scanner refuses Windows-unsafe and ambiguous entry names', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const badName of [
    'CON', 'con.txt', 'PRN', 'aux.json', 'nul', 'COM1',
    'com9.test', 'LPT1.txt', 'lpt9', 'data.txt.',
    'trailing ', 'name:stream', 'bad\nname', 'bad\tname', 'bad\x7fname',
  ]) {
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(badName)],
      () => { inspected++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(inspected, 0);
  }
  for (const safe of ['console.json', 'com10.json', 'lpt10.json',
    'example file.json', '.gitkeep', 'fixture.json']) {
    assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
      () => [ordinary(safe)], () => stat));
  }
});

test('recursive scanner refuses NFC and casefold name collisions', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const nonNfc of ['cafe\u0301.json', 'A\u030a.txt']) {
    assert.notEqual(nonNfc, nonNfc.normalize('NFC'));
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(nonNfc)], () => stat),
    /Invalid or duplicate test-tree directory entry/);
  }
  for (const pair of [
    ['Case.json', 'case.json'], ['README.md', 'readme.md'],
    ['\u00c9cole.txt', '\u00e9cole.txt'],
  ]) {
    let checked = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => pair.map(ordinary),
      () => { checked++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(checked, 0);
  }
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [ordinary('caf\u00e9.json'), ordinary('other.json')],
    () => stat));
});

test('recursive scanner refuses all Windows-forbidden filename characters', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const badName of [
    'angle<left.json', 'angle>right.json', 'quoted"name.json',
    'pipe|file.json', 'question?.json', 'star*.json',
    'stream:file.json', 'folder\\file.json', 'folder/file.json',
  ]) {
    let checked = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(badName)],
      () => { checked++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(checked, 0);
  }
  for (const allowed of [
    'angle-left.json', 'star-name.json', 'question-mark.json',
    'café.json', 'normal_file.test.json',
  ]) {
    assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
      () => [ordinary(allowed)], () => stat));
  }
});

test('recursive scanner refuses invisible Unicode formatting and separators', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const badName of [
    'zero\u200bwidth.json', 'join\u200dhere.json',
    'left\u200eright.json', 'right\u200fleft.json',
    'word\u2060joiner.json', 'bom\uFEFFinside.json',
    'line\u2028break.json', 'paragraph\u2029break.json',
    'control\u0085next.json',
  ]) {
    let checked = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(badName)],
      () => { checked++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(checked, 0);
  }
  for (const allowed of [
    'café.json', '東京.json', 'ملف.json', 'данные.json',
    'example file.json',
  ]) {
    assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
      () => [ordinary(allowed)], () => stat));
  }
});

test('recursive scanner refuses unpaired UTF-16 surrogate code units', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  for (const invalid of [
    '\ud800.json', '\udbff.json', 'data\udc00.json',
    'data\udfff', '\ud800A', '\ud800\ud800', '\udc00\udc00',
  ]) {
    assert.equal(hasUnpairedUtf16Surrogate(invalid), true);
    let checked = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(invalid)], () => { checked++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(checked, 0);
  }
  for (const valid of [
    'emoji-\ud83d\ude80.json', 'music-\ud834\udd1e.json',
    '日本語.json', 'plain.json',
  ]) {
    assert.equal(hasUnpairedUtf16Surrogate(valid), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
      () => [ordinary(valid)], () => stat));
  }
  assert.equal(hasUnpairedUtf16Surrogate(null), true);
});

test('recursive scanner enforces a 255-byte UTF-8 name component limit', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  const accepted = [
    'a'.repeat(255),
    'é'.repeat(127) + 'a',
    '🚀'.repeat(63) + 'abc',
  ];
  const refused = [
    'a'.repeat(256),
    'é'.repeat(128),
    '🚀'.repeat(64),
  ];
  for (const name of accepted) {
    assert.equal(Buffer.byteLength(name, 'utf8'), 255);
    assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
      () => [ordinary(name)], () => stat));
  }
  for (const name of refused) {
    assert.ok(Buffer.byteLength(name, 'utf8') > 255);
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests('/root',
      () => [ordinary(name)],
      () => { inspected++; return stat; }),
    /Invalid or duplicate test-tree directory entry/);
    assert.equal(inspected, 0);
  }
});

// Build an exact-byte UTF-8 path without violating the 255-byte component cap.
function boundedAsciiTestRoot(byteLength) {
  let path = '/root';
  while (byteLength - Buffer.byteLength(path, 'utf8') > 256) {
    path += '/' + 'a'.repeat(255);
  }
  const remaining = byteLength - Buffer.byteLength(path, 'utf8');
  if (remaining > 0) {
    if (remaining < 2) throw new Error('Cannot form exact-byte path');
    path += '/' + 'a'.repeat(remaining - 1);
  }
  return path;
}

test('recursive scanner bounds complete UTF-8 path length before inspecting files', () => {
  const ordinary = (name) => ({
    name, isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  });
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  const path = boundedAsciiTestRoot(4095);
  assert.equal(Buffer.byteLength(path, 'utf8'), 4095);
  assert.doesNotThrow(() => validateTestTreePathLength(path));
  assert.throws(() => validateTestTreePathLength(boundedAsciiTestRoot(4096)), 
    /UTF-8 path exceeds 4095-byte limit/);
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests(path,
    () => [ordinary('x')], () => { inspections++; return stat; }),
  /UTF-8 path exceeds 4095-byte limit/);
  assert.equal(inspections, 0);
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [ordinary('normal.json')], () => stat));
});

test('recursive scanner rejects an oversized root before enumeration', () => {
  let reads = 0;
  assert.throws(() => validateNestedFilesystemTests(
    '/' + Array(17).fill('é'.repeat(125)).join('/'),
    () => { reads++; return []; }),
  /UTF-8 path exceeds 4095-byte limit/);
  assert.equal(reads, 0);
  for (const invalid of ['', null]) {
    assert.throws(() => validateTestTreePathLength(invalid),
      /Invalid test-tree UTF-8 path encoding/);
  }
});

test('recursive scanner refuses malformed root path encodings before enumeration', () => {
  const malformed = [
    '/root/\u0000hidden', '/root/\ud800', '/root/\udc00',
    '/root/\ud800x', '/root/\udc00\udc00',
  ];
  for (const root of malformed) {
    let enumerations = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerations++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerations, 0);
    assert.equal(inspections, 0);
  }
  for (const valid of ['/root/café', '/root/🚀', '/root/東京']) {
    assert.doesNotThrow(() => validateTestTreePathLength(valid));
    assert.doesNotThrow(() => validateNestedFilesystemTests(valid, () => []));
  }
});

test('UTF-8 path validator retains separate encoding and length errors', () => {
  assert.throws(() => validateTestTreePathLength(boundedAsciiTestRoot(4096)), 
    /UTF-8 path exceeds 4095-byte limit/);
  assert.throws(() => validateTestTreePathLength('/root/\u0000' + boundedAsciiTestRoot(4096).slice(6)),
    /UTF-8 path exceeds 4095-byte limit/);
  assert.throws(() => validateTestTreePathLength('/root/\u0000file'),
    /Invalid test-tree UTF-8 path encoding/);
  assert.doesNotThrow(() => validateTestTreePathLength('/root/' + '🚀'.repeat(60)));
});

test('recursive scanner refuses hidden formatting and controls in full root paths', () => {
  const hidden = [
    '/root/\u200bhidden', '/root/\u200djoined',
    '/root/\u200frtl', '/root/\u2060word',
    '/root/\ufeffbom', '/root/\u2028line',
    '/root/\u2029paragraph', '/root/\u0085control',
    '/root/\u007fdel', '/root/\tcolumn',
  ];
  for (const root of hidden) {
    let enumerations = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerations++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerations, 0);
    assert.equal(inspections, 0);
  }
  for (const valid of [
    '/root/normal space', '/root/café', '/root/東京',
    '/root/🚀',
  ]) {
    assert.doesNotThrow(() => validateTestTreePathLength(valid));
    assert.doesNotThrow(() => validateNestedFilesystemTests(valid, () => []));
  }
});

test('recursive scanner refuses explicit dot and parent path segments', () => {
  for (const root of [
    '/root/./tests', '/root/../tests', '/./root', '/../root',
    '/root/.', '/root/..', '/root/.../tests', 'tests/./fixtures',
    'tests/../secrets', 'C:\\root\\..\\tests',
    'C:\\root\\.\\tests', '.\\tests', '..\\tests',
  ]) {
    let enumerated = 0;
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerated++; return []; },
      null, () => { inspected++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerated, 0);
    assert.equal(inspected, 0);
  }
  for (const allowed of [
    '/root/...safe/tests', '/root/.github/tests',
    '/root/dot..name', '/root/normal/tests',
    'C:\\root\\normal\\tests',
  ]) {
    assert.doesNotThrow(() => validateTestTreePathLength(allowed));
  }
});

test('recursive scanner enforces NFC normalization of the entire supplied root', () => {
  const decomposed = [
    '/root/cafe\u0301/tests', '/root/A\u030a/tests',
    'C:\\Users\\cafe\u0301\\tests',
    'relative/cafe\u0301/tests',
  ];
  for (const root of decomposed) {
    assert.notEqual(root, root.normalize('NFC'));
    let enumerations = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerations++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerations, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '/root/café/tests', '/root/Å/tests',
    'C:\\Users\\café\\tests', '/root/東京/🚀',
  ]) {
    assert.equal(root, root.normalize('NFC'));
    assert.doesNotThrow(() => validateTestTreePathLength(root));
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses repeated or mixed full-path separators', () => {
  const ambiguous = [
    '/root//tests', '/root///tests',
    'root\\\\tests', 'root\\/tests',
    'root/\\tests', '/\\root/tests',
    '\\/root/tests', 'C:\\root\\\\tests',
    '//server///share/tests', '\\\\server\\\\share\\tests',
  ];
  for (const root of ambiguous) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '/root/tests', 'root/tests', 'C:\\root\\tests',
    '\\\\server\\share\\tests', '//server/share/tests',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateTestTreePathLength(root));
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
  assert.equal(hasAmbiguousTestTreeSeparators(null), true);
});

test('recursive scanner refuses incomplete UNC roots before filesystem access', () => {
  const incomplete = [
    '//', '//server', '//server/', '//server//',
    '\\\\', '\\\\server', '\\\\server\\', '\\\\server\\\\',
  ];
  for (const root of incomplete) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '//server/share', '//server/share/tests',
    '\\\\server\\share', '\\\\server\\share\\tests',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateTestTreePathLength(root));
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses Windows device namespace prefixes as UNC paths', () => {
  const special = [
    '\\\\?\\C:\\tests', '\\\\.\\PhysicalDrive0',
    '\\\\?\\UNC\\server\\share', '//?/C:/tests',
    '//./PhysicalDrive0', '//?/UNC/server/share',
    '//server/sha?re', '\\\\ser*ver\\share',
  ];
  for (const root of special) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '\\\\server\\share', '\\\\server\\share\\tests',
    '//server/share', '//server/share/tests',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses reserved and oversized UNC server or share names', () => {
  const invalid = [
    '//CON/share', '//server/NUL', '//aux.txt/share',
    '//server/COM1', '//server/lpt9.log',
    '//server./share', '//server/share.',
    '//server /share', '//server/share ',
    '//'+ 's'.repeat(256) + '/share',
    '//server/' + 'é'.repeat(128),
    '\\\\PRN\\share', '\\\\server\\AUX.txt',
  ];
  for (const root of invalid) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '//console/share', '//server/com10',
    '//server/café', '//école/share',
    '\\\\server\\lpt10', '//server/share-name',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses Windows drive-relative roots', () => {
  const ambiguous = [
    'C:', 'C:tests', 'c:tests\\fixtures',
    'D:relative/file.json', 'Z:folder',
  ];
  for (const root of ambiguous) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let enumerations = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerations++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerations, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    'C:\\tests', 'c:/tests', 'D:\\tests\\fixtures',
    'Z:/normal/tests', '/root/normal/tests',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateTestTreePathLength(root));
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses mixed separators in drive-absolute roots', () => {
  for (const root of [
    'C:\\tests/sub', 'D:/tests\\sub',
    'c:\\root/fixtures\\nested', 'Z:/root\\fixtures/sub',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    'C:\\tests\\sub', 'D:/tests/sub', 'c:\\root\\fixtures',
    'Z:/root/fixtures', '/root/fixtures',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses mixed separators inside UNC network roots', () => {
  const ambiguous = [
    '//server\\share', '//server/share\\nested',
    '//server\\share/nested',
    '\\\\server/share', '\\\\server\\share/nested',
    '\\\\server/share\\nested',
  ];
  for (const root of ambiguous) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let enumerated = 0;
    let inspected = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { enumerated++; return []; },
      null, () => { inspected++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(enumerated, 0);
    assert.equal(inspected, 0);
  }
  for (const root of [
    '//server/share', '//server/share/nested',
    '\\\\server\\share', '\\\\server\\share\\nested',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses trailing separators on non-volume root paths', () => {
  for (const root of [
    '/root/tests/', 'tests/', 'C:\\tests\\',
    'D:/tests/', '//server/share/', '\\\\server\\share\\',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), true);
    let reads = 0;
    let inspections = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { inspections++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(inspections, 0);
  }
  for (const root of [
    '/', '\\', 'C:\\', 'D:/',
    '/root/tests', 'C:\\tests', '//server/share',
  ]) {
    assert.equal(hasAmbiguousTestTreeSeparators(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner refuses nonportable directory components in full root', () => {
  const invalid = [
    '/root/AUX/tests', '/root/con.txt/tests', '/root/COM1/report',
    '/root/LPT9.log/tests', '/root/hidden./tests', '/root/hidden /tests',
    '/root/sub:stream/tests', '/root/name?/tests', 'C:\\Users\\NUL\\tests',
    'D:/data/PRN.txt/tests', '//server/share/aux/logs',
  ];
  for (const root of invalid) {
    assert.equal(hasNonportableTestTreePathComponent(root), true);
    let read = 0;
    let stat = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { read++; return []; },
      null, () => { stat++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(read, 0);
    assert.equal(stat, 0);
  }
  for (const root of [
    '/root/console/tests', '/root/COM10/tests', '/root/hidden.name/tests',
    '/root/normal space/tests', 'C:\\Users\\normal\\tests',
    'D:/data/normal/tests', '//server/share/normal/tests',
  ]) {
    assert.equal(hasNonportableTestTreePathComponent(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('recursive scanner bounds every supplied parent directory component to 255 UTF-8 bytes', () => {
  const validAscii = 'a'.repeat(255);
  const invalidAscii = 'a'.repeat(256);
  const validUtf8 = 'é'.repeat(127) + 'a';
  const invalidUtf8 = 'é'.repeat(128);
  assert.equal(Buffer.byteLength(validUtf8, 'utf8'), 255);
  assert.equal(Buffer.byteLength(invalidUtf8, 'utf8'), 256);
  for (const root of [
    '/root/' + invalidAscii + '/tests',
    '/root/' + invalidUtf8 + '/tests',
    'C:\\Users\\' + invalidAscii + '\\tests',
    '//server/share/' + invalidUtf8 + '/tests',
  ]) {
    assert.equal(hasNonportableTestTreePathComponent(root), true);
    let reads = 0;
    let stats = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { stats++; return null; }),
    /Invalid test-tree UTF-8 path encoding/);
    assert.equal(reads, 0);
    assert.equal(stats, 0);
  }
  for (const root of [
    '/root/' + validAscii + '/tests',
    '/root/' + validUtf8 + '/tests',
    'C:\\Users\\' + validAscii + '\\tests',
    '//server/share/' + validUtf8 + '/tests',
  ]) {
    assert.equal(hasNonportableTestTreePathComponent(root), false);
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
});

test('whole-path byte budget remains independent of per-component limits', () => {
  for (const [bytes, allowed] of [[4094, true], [4095, true], [4096, false]]) {
    const path = boundedAsciiTestRoot(bytes);
    assert.equal(Buffer.byteLength(path, 'utf8'), bytes);
    assert.ok(path.split('/').filter(Boolean).every((part) =>
      Buffer.byteLength(part, 'utf8') <= 255));
    if (allowed) {
      assert.doesNotThrow(() => validateTestTreePathLength(path));
    } else {
      assert.throws(() => validateTestTreePathLength(path),
        /UTF-8 path exceeds 4095-byte limit/);
    }
  }
});

test('recursive scanner refuses Windows superscript device aliases in every name context', () => {
  const aliases = ['COM¹', 'COM²', 'COM³', 'LPT¹', 'LPT²', 'LPT³',
    'com¹.txt', 'lpt³.log'];
  for (const name of aliases) {
    assert.throws(() => validateTestTreeEntryName(name, new Set()),
      /Invalid or duplicate test-tree directory entry/);
    const roots = ['/root/' + name + '/tests',
      'C:\\Users\\' + name + '\\tests',
      '//server/' + name + '/tests',
      '//' + name + '/share/tests'];
    for (const root of roots) {
      let reads = 0;
      let stats = 0;
      assert.throws(() => validateNestedFilesystemTests(root,
        () => { reads++; return []; },
        null, () => { stats++; return null; }),
      /Invalid test-tree UTF-8 path encoding/);
      assert.equal(reads, 0);
      assert.equal(stats, 0);
    }
  }
  for (const safe of ['COM⁴', 'LPT⁴', 'COM10', 'LPT10', 'COMx']) {
    assert.doesNotThrow(() => validateTestTreeEntryName(safe, new Set()));
    assert.doesNotThrow(() => validateTestTreePathLength('/root/' + safe + '/tests'));
  }
});

test('recursive scanner bounds complete root path components before filesystem access', () => {
  const posix128 = '/' + Array(128).fill('a').join('/');
  const posix129 = posix128 + '/a';
  const drive128 = 'C:\\' + Array(128).fill('a').join('\\');
  const drive129 = drive128 + '\\a';
  const unc128 = '//server/share/' + Array(126).fill('a').join('/');
  const unc129 = unc128 + '/a';
  for (const root of [posix128, drive128, unc128]) {
    assert.doesNotThrow(() => validateTestTreePathLength(root));
    assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => []));
  }
  for (const root of [posix129, drive129, unc129]) {
    assert.ok(Buffer.byteLength(root, 'utf8') < 4095);
    let reads = 0;
    let stats = 0;
    assert.throws(() => validateNestedFilesystemTests(root,
      () => { reads++; return []; },
      null, () => { stats++; return null; }),
    /Test-tree path exceeds 128-component limit/);
    assert.equal(reads, 0);
    assert.equal(stats, 0);
  }
  const ordinary = (name) => ({
    name, isDirectory: () => true, isFile: () => false,
    isSymbolicLink: () => false,
  });
  let enumerations = 0;
  assert.throws(() => validateNestedFilesystemTests(posix128,
    () => { enumerations++; return [ordinary('a')]; }),
  /Test-tree path exceeds 128-component limit/);
  assert.equal(enumerations, 1);
  assert.doesNotThrow(() => validateTestTreePathLength('/root/café/🚀'));
});

test('recursive scanner snapshots accessor-backed entry names exactly once', () => {
  let nameReads = 0;
  let observedPath = null;
  const entry = {
    get name() {
      nameReads++;
      return nameReads === 1 ? 'safe.json' : '../unsafe.test.mjs';
    },
    isDirectory: () => false,
    isFile: () => true,
    isSymbolicLink: () => false,
  };
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [entry],
    (path) => { observedPath = path; return stat; }));
  assert.equal(nameReads, 1);
  assert.equal(observedPath, '/root/safe.json');
});

test('recursive scanner cannot bypass nested test detection through mutable name getter', () => {
  let nameReads = 0;
  let inspections = 0;
  const entry = {
    get name() {
      nameReads++;
      return nameReads === 1 ? 'hidden.test.mjs' : 'safe.json';
    },
    isDirectory: () => false,
    isFile: () => true,
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateNestedFilesystemTests('/root',
    (directory) => directory === '/root'
      ? [{name: 'nested', isDirectory: () => true, isFile: () => false,
          isSymbolicLink: () => false}]
      : [entry],
    () => { inspections++; return null; }),
  /Nested filesystem test files are not approved/);
  assert.equal(nameReads, 1);
  assert.equal(inspections, 0);
});

test('recursive scanner refuses a malformed first accessor name before inspection', () => {
  let nameReads = 0;
  let inspections = 0;
  const entry = {
    get name() {
      nameReads++;
      return nameReads === 1 ? '../bad' : 'safe.json';
    },
    isDirectory: () => false,
    isFile: () => true,
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [entry], () => { inspections++; return null; }),
  /Invalid or duplicate test-tree directory entry/);
  assert.equal(nameReads, 1);
  assert.equal(inspections, 0);
});

test('recursive scanner snapshots accessor-backed Dirent type predicate functions', () => {
  const calls = { directory: 0, file: 0, symbolic: 0 };
  const entry = {
    name: 'safe.json',
    get isDirectory() {
      calls.directory++;
      return calls.directory === 1 ? () => false : () => true;
    },
    get isFile() {
      calls.file++;
      return calls.file === 1 ? () => true : () => false;
    },
    get isSymbolicLink() {
      calls.symbolic++;
      return calls.symbolic === 1 ? () => false : () => true;
    },
  };
  let inspected = 0;
  const stat = { isFile: () => true, isSymbolicLink: () => false,
    nlink: 1, dev: 2, ino: 11 };
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [entry], () => { inspected++; return stat; }));
  assert.deepEqual(calls, { directory: 1, file: 1, symbolic: 1 });
  assert.equal(inspected, 1);
});

test('recursive scanner refuses accessor-supplied invalid predicate on first read', () => {
  let reads = 0;
  let inspected = 0;
  const entry = {
    name: 'safe.json',
    isDirectory: () => false,
    isFile: () => true,
    get isSymbolicLink() {
      reads++;
      return reads === 1 ? true : () => false;
    },
  };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry],
    () => { inspected++; return null; }),
  /Invalid test-tree directory entry type metadata/);
  assert.equal(reads, 1);
  assert.equal(inspected, 0);
});

test('Dirent predicate snapshots retain receiver binding', () => {
  const entry = {
    name: 'safe.json',
    fileTag: 'regular',
    isDirectory() { return this.fileTag === 'directory'; },
    isFile() { return this.fileTag === 'regular'; },
    isSymbolicLink() { return this.fileTag === 'symlink'; },
  };
  assert.deepEqual(validateTestTreeEntryShape(entry),
    {directory: false, file: true, symbolicLink: false});
});

test('lstat predicate validation pins accessor-backed function references', () => {
  const calls = { directory: 0, file: 0, link: 0 };
  const stat = {
    get isDirectory() {
      calls.directory++;
      return calls.directory === 1 ? () => false : () => true;
    },
    get isFile() {
      calls.file++;
      return calls.file === 1 ? () => true : () => false;
    },
    get isSymbolicLink() {
      calls.link++;
      return calls.link === 1 ? () => false : () => true;
    },
  };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.deepEqual(calls, { directory: 1, file: 1, link: 1 });
});

test('lstat predicate validator rejects invalid first accessor result', () => {
  let reads = 0;
  const stat = {
    isFile: () => true,
    get isSymbolicLink() {
      reads++;
      return reads === 1 ? 'false' : () => false;
    },
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'),
    /Invalid test-tree filesystem type metadata/);
  assert.equal(reads, 1);
});

test('lstat type snapshots retain receiver and legacy one-predicate compatibility', () => {
  const stat = {
    kind: 'file',
    isFile() { return this.kind === 'file'; },
    isDirectory() { return this.kind === 'directory'; },
    isSymbolicLink() { return this.kind === 'link'; },
  };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.equal(validateTestTreeStatType(stat, 'directory'), false);
  assert.equal(validateTestTreeStatType({
    isFile: () => true, isSymbolicLink: () => false,
  }, 'file'), true);
});

test('recursive scanner pins directory identity before mutating observer callback', () => {
  const stat = {
    dev: 5, ino: 11,
    isDirectory: () => true, isFile: () => false,
    isSymbolicLink: () => false,
  };
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [],
    null, () => { inspections++; return stat; },
    (_path, metadata) => { metadata.ino = 99; }),
  /Test-tree directory identity changed during enumeration/);
  assert.equal(inspections, 2);
});

test('recursive scanner pins file identity before mutating observer callback', () => {
  const stat = {
    dev: 5, ino: 11, nlink: 1,
    isFile: () => true, isDirectory: () => false,
    isSymbolicLink: () => false,
  };
  const entry = {
    name: 'safe.json',
    isDirectory: () => false, isFile: () => true,
    isSymbolicLink: () => false,
  };
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests('/root',
    () => [entry],
    () => { inspections++; return stat; },
    null, null, (_path, metadata) => { metadata.ino = 99; }),
  /Test-tree file identity changed during inspection/);
  assert.equal(inspections, 2);
});

test('recursive scanner preserves matching identities through callbacks', () => {
  const entry = {
    name: 'safe.json', isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false,
  };
  const dir = {
    dev: 5, ino: 10, isDirectory: () => true,
    isFile: () => false, isSymbolicLink: () => false,
  };
  const file = {
    dev: 5, ino: 11, nlink: 1, isDirectory: () => false,
    isFile: () => true, isSymbolicLink: () => false,
  };
  let directories = 0;
  let files = 0;
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root',
    () => [entry], () => file, () => dir,
    () => { directories++; }, () => { files++; }));
  assert.equal(directories, 1);
  assert.equal(files, 1);
});

test('test-tree identity recorders store exactly the validated getter values', () => {
  for (const [record, kind] of [
    [recordTestTreeDirectoryIdentity, 'directory'],
    [recordTestTreeFileIdentity, 'file'],
  ]) {
    const reads = { dev: 0, ino: 0, nlink: 0 };
    const metadata = {
      isDirectory: () => kind === 'directory',
      isFile: () => kind === 'file',
      isSymbolicLink: () => false,
      get dev() { return ++reads.dev === 1 ? 5 : -1; },
      get ino() { return ++reads.ino === 1 ? 11 : 0; },
      get nlink() { return ++reads.nlink === 1 ? 1 : 2; },
    };
    const identities = new Map();
    record(identities, '/root/entry', metadata);
    assert.deepEqual(identities.get('/root/entry'), { dev: 5, ino: 11 });
    assert.ok(Object.isFrozen(identities.get('/root/entry')));
    assert.deepEqual(reads, { dev: 1, ino: 1, nlink: kind === 'file' ? 1 : 0 });
  }
});

test('test-tree identity recorders reject invalid initial getter values without recording', () => {
  for (const [record, kind] of [
    [recordTestTreeDirectoryIdentity, 'directory'],
    [recordTestTreeFileIdentity, 'file'],
  ]) {
    let reads = 0;
    const metadata = {
      isDirectory: () => kind === 'directory',
      isFile: () => kind === 'file',
      isSymbolicLink: () => false,
      dev: 5, nlink: 1,
      get ino() { return ++reads === 1 ? 0 : 11; },
    };
    const identities = new Map();
    assert.throws(() => record(identities, '/root/entry', metadata), /Cannot pin test-tree/);
    assert.equal(reads, 1);
    assert.equal(identities.size, 0);
  }
});

test('all additional identity capture functions pin validated numeric getter values', () => {
  const cases = [
    ['dependency', (make) => [...captureDependencyManifestIdentities(() => make('file')).values()], 'file'],
    ['security directory', (make) => [...captureSecurityDirectoryIdentities(() => make('directory')).values()], 'directory'],
    ['security source', (make) => [...captureSecuritySourceIdentities(['scripts/example.mjs'], (path) => make(path === 'scripts' ? 'directory' : 'file')).values()], 'file'],
    ['mandatory test', (make) => [...captureMandatoryTestIdentities([{ name: 'a.test.mjs' }], () => make('file')).values()], 'file'],
    ['test root', (make) => [captureTestRootIdentity(make('directory'))], 'directory'],
  ];
  for (const [label, capture] of cases) {
    const make = (kind) => {
      let devReads = 0, inoReads = 0, linkReads = 0;
      return {
        isFile: () => kind === 'file',
        isDirectory: () => kind === 'directory',
        isSymbolicLink: () => false,
        get dev() { return ++devReads === 1 ? 5 : -1; },
        get ino() { return ++inoReads === 1 ? 11 : 0; },
        get nlink() { return ++linkReads === 1 ? 1 : 2; },
      };
    };
    for (const identity of capture(make)) {
      assert.deepEqual(identity, { dev: 5, ino: 11 }, label);
      assert.ok(Object.isFrozen(identity), label);
    }
  }
});

test('additional identity capture functions reject invalid first inode readings', () => {
  const make = (kind) => {
    let reads = 0;
    return {
      isFile: () => kind === 'file',
      isDirectory: () => kind === 'directory',
      isSymbolicLink: () => false,
      dev: 5, nlink: 1,
      get ino() { return ++reads === 1 ? 0 : 11; },
    };
  };
  assert.throws(() => captureDependencyManifestIdentities(() => make('file')), /Cannot pin/);
  assert.throws(() => captureSecurityDirectoryIdentities(() => make('directory')), /Cannot pin/);
  assert.throws(() => captureSecuritySourceIdentities(['scripts/example.mjs'], (path) => make(path === 'scripts' ? 'directory' : 'file')), /Cannot pin/);
  assert.throws(() => captureMandatoryTestIdentities([{ name: 'a.test.mjs' }], () => make('file')), /Cannot pin/);
  assert.throws(() => captureTestRootIdentity(make('directory')), /Cannot pin/);
});

test('root identity verification never re-reads validated expected values', () => {
  let reads = 0;
  const expected = { dev: 5, get ino() { return ++reads === 1 ? 11 : 99; } };
  const stat = { dev: 5, ino: 11, isDirectory: () => true, isSymbolicLink: () => false };
  assert.doesNotThrow(() => verifyTestRootIdentity(stat, expected));
  assert.equal(reads, 1);
});

test('identity verification rejects matching but invalid numeric identities', () => {
  const invalid = { dev: -1, ino: 0 };
  const stat = { ...invalid, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  const directory = { ...invalid, isDirectory: () => true, isSymbolicLink: () => false };
  const map = (paths) => new Map(paths.map(path => [path, invalid]));
  assert.throws(() => verifyDependencyManifestIdentities(() => stat, map(DEPENDENCY_MANIFEST_PATHS)), /identity changed/);
  assert.throws(() => verifySecurityDirectoryIdentities(() => directory, map(SECURITY_DIRECTORY_PATHS)), /identity changed/);
  assert.throws(() => verifySecuritySourceIdentities(['scripts/example.mjs'], (path) => path === 'scripts' ? directory : stat, map(['scripts/example.mjs'])), /identity changed/);
  assert.throws(() => verifyMandatoryTestIdentities([{ name: 'a.test.mjs' }], () => stat, map(['a.test.mjs'])), /identity changed/);
  assert.throws(() => verifyTestTreeDirectoryIdentities(map(['root']), map(['root'])), /identity changed/);
  assert.throws(() => verifyTestTreeFileIdentities(map(['file']), map(['file'])), /identity changed/);
  assert.throws(() => verifyTestRootIdentity(directory, invalid), /identity changed/);
});

test('legacy root and manifest validators pin symlink predicates before invoking type predicates', () => {
  for (const kind of ['file', 'directory']) {
    let calls = 0;
    const metadata = {
      nlink: 1,
      isSymbolicLink() { calls++; return true; },
      [kind === 'file' ? 'isFile' : 'isDirectory']() {
        this.isSymbolicLink = () => false;
        return true;
      },
    };
    if (kind === 'file') {
      assert.throws(() => validateDependencyManifestTypes(() => metadata), /predicate descriptor changed/);
    } else {
      assert.throws(() => validateTestDirectory(metadata), /predicate descriptor changed/);
    }
    assert.equal(calls, 0);
  }
});

test('legacy type validators reject nonboolean predicate results', () => {
  for (const [ordinary, linked] of [[1, false], [true, 0], [true, undefined]]) {
    assert.throws(() => validateTestDirectory({
      isDirectory: () => ordinary, isSymbolicLink: () => linked,
    }), /not a regular directory/);
    assert.throws(() => validateDependencyManifestTypes(() => ({
      isFile: () => ordinary, isSymbolicLink: () => linked, nlink: 1,
    })), /not a singly linked regular file/);
  }
});

test('legacy root and manifest predicates retain original receiver binding', () => {
  const metadata = {
    kind: 'file', nlink: 1,
    isFile() { return this.kind === 'file'; },
    isDirectory() { return this.kind === 'directory'; },
    isSymbolicLink() { return this.kind === 'link'; },
  };
  assert.doesNotThrow(() => validateDependencyManifestTypes(() => metadata));
  metadata.kind = 'directory';
  assert.doesNotThrow(() => validateTestDirectory(metadata));
});

test('legacy stat validators refuse contradictory or malformed opposite predicates', () => {
  for (const opposite of [() => true, () => 0, true, null]) {
    const file = { isFile: () => true, isDirectory: opposite, isSymbolicLink: () => false, nlink: 1 };
    const dir = { isDirectory: () => true, isFile: opposite, isSymbolicLink: () => false };
    assert.throws(() => validateDependencyManifestTypes(() => file), /not a singly linked regular file/);
    assert.throws(() => validateTestDirectory(dir), /not a regular directory/);
  }
});

test('legacy stat validators pin opposite predicates before invoking the required predicate', () => {
  const stat = {
    nlink: 1,
    isDirectory: () => true,
    isSymbolicLink: () => false,
    isFile() { this.isDirectory = () => false; return true; },
  };
  assert.throws(() => validateDependencyManifestTypes(() => stat), /predicate descriptor changed/);
});

test('legacy stat validators accept unambiguous dual and single predicate metadata', () => {
  for (const isDirectory of [undefined, () => false]) {
    assert.doesNotThrow(() => validateDependencyManifestTypes(() => ({
      isFile: () => true, isDirectory, isSymbolicLink: () => false, nlink: 1,
    })));
  }
  for (const isFile of [undefined, () => false]) {
    assert.doesNotThrow(() => validateTestDirectory({
      isDirectory: () => true, isFile, isSymbolicLink: () => false,
    }));
  }
});

test('unified stat classification agrees across legacy and recursive validation', () => {
  for (const kind of ['file', 'directory']) {
    const make = (ordinary, linked, opposite) => ({
      nlink: 1,
      [kind === 'file' ? 'isFile' : 'isDirectory']: () => ordinary,
      [kind === 'file' ? 'isDirectory' : 'isFile']: opposite,
      isSymbolicLink: () => linked,
    });
    const legacy = stat => kind === 'file'
      ? validateDependencyManifestTypes(() => stat) : validateTestDirectory(stat);
    for (const [ordinary, linked, opposite] of [
      [true, false, undefined], [true, false, () => false],
    ]) {
      assert.equal(validateTestTreeStatType(make(ordinary, linked, opposite), kind), true);
      assert.doesNotThrow(() => legacy(make(ordinary, linked, opposite)));
    }
    for (const [ordinary, linked, opposite] of [
      [false, false, () => true], [true, true, () => false],
      [true, false, () => true], [true, false, () => 0],
      [1, false, undefined], [true, undefined, undefined],
      [true, false, null],
    ]) {
      let accepted = false;
      try { accepted = validateTestTreeStatType(make(ordinary, linked, opposite), kind); } catch {}
      assert.equal(accepted, false);
      assert.throws(() => legacy(make(ordinary, linked, opposite)));
    }
  }
});

test('unified stat classification retains recursive diagnostic distinctions', () => {
  const stat = { isFile: () => true, isSymbolicLink: () => false };
  assert.throws(() => validateTestTreeStatType({ ...stat, isDirectory: null }, 'file'),
    /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeStatType({ ...stat, isDirectory: () => true }, 'file'),
    /Contradictory test-tree filesystem type metadata/);
  assert.equal(validateTestTreeStatType({ ...stat, isSymbolicLink: () => true }, 'file'), false);
});

test('Dirent and stat validators snapshot each predicate exactly once', () => {
  for (const validate of [
    metadata => validateTestTreeEntryShape(metadata),
    metadata => validateTestTreeStatType(metadata, 'file'),
  ]) {
    const reads = { directory: 0, file: 0, symbolic: 0 };
    const metadata = {
      get isDirectory() { reads.directory++; return () => false; },
      get isFile() { reads.file++; return () => true; },
      get isSymbolicLink() { reads.symbolic++; return () => false; },
    };
    const result = validate(metadata);
    assert.deepEqual(reads, { directory: 1, file: 1, symbolic: 1 });
    assert.ok(result === true || (result.file === true && result.symbolicLink === false));
  }
});

test('shared predicate snapshots preserve distinct Dirent and stat requirements', () => {
  const stat = { isFile: () => true, isSymbolicLink: () => false };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.throws(() => validateTestTreeEntryShape(stat), /Invalid test-tree directory entry type metadata/);
  const entry = { isFile: () => true, isDirectory: () => false };
  assert.deepEqual(validateTestTreeEntryShape(entry), { directory: false, file: true, symbolicLink: false });
  assert.throws(() => validateTestTreeStatType(entry, 'file'), /Invalid test-tree filesystem type metadata/);
});

test('predicate invocation ignores own call overrides for Dirent and stat', () => {
  let intercepted = 0;
  const make = (value) => {
    const predicate = function () { assert.equal(this.marker, 'receiver'); return value; };
    Object.defineProperty(predicate, 'call', {
      get() { intercepted++; throw new Error('untrusted call getter'); },
    });
    return predicate;
  };
  const metadata = { marker: 'receiver', nlink: 1,
    isDirectory: make(false), isFile: make(true), isSymbolicLink: make(false) };
  assert.deepEqual(validateTestTreeEntryShape(metadata),
    { directory: false, file: true, symbolicLink: false });
  assert.equal(validateTestTreeStatType(metadata, 'file'), true);
  assert.doesNotThrow(() => validateDependencyManifestTypes(() => metadata));
  assert.equal(intercepted, 0);
});

test('predicate invocation cannot be forged by a replacement call method', () => {
  const predicate = () => false;
  predicate.call = () => true;
  const stat = { isFile: predicate, isSymbolicLink: () => false, nlink: 1 };
  assert.equal(validateTestTreeStatType(stat, 'file'), false);
  assert.throws(() => validateDependencyManifestTypes(() => stat),
    /not a singly linked regular file/);
});

test('predicate invocation retains the intrinsic after Reflect.apply replacement', () => {
  const original = Reflect.apply;
  let intercepted = 0;
  try {
    Reflect.apply = () => { intercepted++; return true; };
    const stat = { isFile: () => true, isDirectory: () => false,
      isSymbolicLink: () => false };
    const result = validateTestTreeStatType(stat, 'file');
    const entry = validateTestTreeEntryShape(stat);
    if (result !== true || entry.file !== true || entry.directory !== false ||
        entry.symbolicLink !== false) throw new Error('predicate invocation changed');
  } finally {
    Reflect.apply = original;
  }
  assert.equal(intercepted, 0);
});

test('identity validation retains captured safe integer intrinsic after replacement', () => {
  const original = Number.isSafeInteger;
  const stat = { dev: 1.5, ino: 11, isDirectory: () => true, isSymbolicLink: () => false };
  let intercepted = 0;
  let error;
  try {
    Number.isSafeInteger = () => { intercepted++; return true; };
    try { captureTestRootIdentity(stat); } catch (caught) { error = caught; }
  } finally { Number.isSafeInteger = original; }
  assert.match(error?.message ?? '', /Cannot pin tests root identity/);
  assert.equal(intercepted, 0);
});

test('identity snapshots retain captured freeze intrinsic after replacement', () => {
  const original = Object.freeze;
  const stat = { dev: 5, ino: 11, isDirectory: () => true, isSymbolicLink: () => false };
  let intercepted = 0;
  let identity;
  try {
    Object.freeze = value => { intercepted++; return value; };
    identity = captureTestRootIdentity(stat);
  } finally { Object.freeze = original; }
  assert.equal(intercepted, 0);
  assert.deepEqual(identity, { dev: 5, ino: 11 });
  assert.ok(Object.isFrozen(identity));
  assert.throws(() => { identity.ino = 99; }, TypeError);
});

test('identity recorder remains protected when predicate replaces numeric and freeze intrinsics', () => {
  const originalInteger = Number.isSafeInteger;
  const originalFreeze = Object.freeze;
  const identities = new Map();
  let intercepted = 0;
  try {
    recordTestTreeFileIdentity(identities, '/root/file', {
      dev: 5, ino: 11, nlink: 1,
      isFile() {
        Number.isSafeInteger = () => { intercepted++; return false; };
        Object.freeze = value => { intercepted++; return value; };
        return true;
      },
      isSymbolicLink: () => false,
    });
  } finally {
    Number.isSafeInteger = originalInteger;
    Object.freeze = originalFreeze;
  }
  assert.equal(intercepted, 0);
  assert.ok(Object.isFrozen(identities.get('/root/file')));
  assert.deepEqual(identities.get('/root/file'), { dev: 5, ino: 11 });
});

test('identity recorders and verifiers ignore overridden map methods', () => {
  const identities = new Map();
  let intercepted = 0;
  for (const method of ['get', 'set', 'has']) {
    Object.defineProperty(identities, method, {
      get() { intercepted++; throw new Error('untrusted map method'); },
    });
  }
  const stat = { dev: 5, ino: 11, nlink: 1, isFile: () => true,
    isSymbolicLink: () => false };
  recordTestTreeFileIdentity(identities, '/root/file', stat);
  assert.throws(() => recordTestTreeFileIdentity(identities, '/root/file', stat),
    /Cannot pin test-tree file identity/);
  const baseline = new Map([['/root/file', { dev: 5, ino: 11 }]]);
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(baseline, identities));
  assert.equal(intercepted, 0);
});

test('identity capture and verification retain map methods after prototype replacement', () => {
  const get = Map.prototype.get;
  const set = Map.prototype.set;
  const has = Map.prototype.has;
  let intercepted = 0;
  const stat = { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  let identities;
  try {
    Map.prototype.get = Map.prototype.set = Map.prototype.has = () => {
      intercepted++; throw new Error('untrusted map prototype method');
    };
    identities = captureDependencyManifestIdentities(() => stat);
    verifyDependencyManifestIdentities(() => stat, identities);
  } finally {
    Map.prototype.get = get;
    Map.prototype.set = set;
    Map.prototype.has = has;
  }
  assert.equal(intercepted, 0);
  assert.equal(identities.size, 2);
});

test('portable entry name validation ignores overridden set methods', () => {
  const names = new Set();
  let intercepted = 0;
  for (const method of ['has', 'add']) {
    Object.defineProperty(names, method, {
      get() { intercepted++; throw new Error('untrusted set method'); },
    });
  }
  validateTestTreeEntryName('fixture.json', names);
  assert.throws(() => validateTestTreeEntryName('fixture.json', names));
  assert.equal(intercepted, 0);
  assert.equal(names.size, 1);
});

test('identity verification ignores forged own size properties', () => {
  const stat = { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  const identities = captureDependencyManifestIdentities(() => stat);
  Object.defineProperty(identities, 'size', { get() { throw new Error('untrusted size'); } });
  assert.doesNotThrow(() => verifyDependencyManifestIdentities(() => stat, identities));
  const incomplete = new Map([['package.json', { dev: 5, ino: 11 }]]);
  Object.defineProperty(incomplete, 'size', { value: 2 });
  assert.throws(() => verifyDependencyManifestIdentities(() => stat, incomplete), /inventory changed/);
});

test('collection brand checks reject prototype impostors before recording', () => {
  const fakeMap = Object.create(Map.prototype);
  const fakeSet = Object.create(Set.prototype);
  const stat = { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  assert.throws(() => recordTestTreeFileIdentity(fakeMap, '/root/file', stat), /Cannot pin/);
  assert.throws(() => validateTestTreeEntryName('fixture.json', fakeSet));
});

test('collection constructors and size getters remain pinned after global replacement', () => {
  const originalMap = globalThis.Map;
  const originalSet = globalThis.Set;
  const descriptor = Object.getOwnPropertyDescriptor(originalMap.prototype, 'size');
  const stat = { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  let identities;
  try {
    globalThis.Map = globalThis.Set = function () { throw new Error('untrusted constructor'); };
    Object.defineProperty(originalMap.prototype, 'size', {
      configurable: true, get() { throw new Error('untrusted size'); },
    });
    identities = captureDependencyManifestIdentities(() => stat);
    verifyDependencyManifestIdentities(() => stat, identities);
    validateTestTreeEntryName('fixture.json', new originalSet());
  } finally {
    globalThis.Map = originalMap;
    globalThis.Set = originalSet;
    Object.defineProperty(originalMap.prototype, 'size', descriptor);
  }
  assert.equal(identities.size, 2);
});

test('identity verification ignores own map iterator and entries overrides', () => {
  const expected = new Map([['/root/file', { dev: 5, ino: 11 }]]);
  const observed = new Map([['/root/file', { dev: 5, ino: 99 }]]);
  let intercepted = 0;
  for (const method of [Symbol.iterator, 'entries']) {
    Object.defineProperty(expected, method, {
      get() { intercepted++; throw new Error('untrusted iterator'); },
    });
  }
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed), /identity changed/);
  assert.throws(() => verifyTestTreeDirectoryIdentities(expected, observed), /identity changed/);
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(expected, expected));
  assert.equal(intercepted, 0);
});

test('inode alias detection cannot be bypassed with an empty custom iterator', () => {
  const directories = new Map([['/root', { dev: 5, ino: 11 }]]);
  const files = new Map([['/root/file', { dev: 5, ino: 11 }]]);
  files[Symbol.iterator] = function* () {};
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inode alias/);
});

test('identity iteration retains native entries and next after prototype replacement', () => {
  const expected = new Map([['/root/file', { dev: 5, ino: 11 }]]);
  const observed = new Map([['/root/file', { dev: 5, ino: 99 }]]);
  const entries = Map.prototype.entries;
  const prototype = Object.getPrototypeOf(expected.entries());
  const next = prototype.next;
  let intercepted = 0;
  let error;
  try {
    Map.prototype.entries = prototype.next = () => {
      intercepted++; throw new Error('untrusted iterator operation');
    };
    try { verifyTestTreeFileIdentities(expected, observed); } catch (caught) { error = caught; }
  } finally {
    Map.prototype.entries = entries;
    prototype.next = next;
  }
  assert.match(error?.message ?? '', /identity changed/);
  assert.equal(intercepted, 0);
});

test('security source capture and verification ignore custom path iterators', () => {
  const paths = ['scripts/a.mjs', 'scripts/b.mjs'];
  let intercepted = 0;
  Object.defineProperty(paths, Symbol.iterator, {
    get() { intercepted++; throw new Error('untrusted path iterator'); },
  });
  const inspect = path => path === 'scripts'
    ? { isDirectory: () => true, isSymbolicLink: () => false }
    : { dev: 5, ino: path.endsWith('a.mjs') ? 11 : 12, nlink: 1,
        isFile: () => true, isSymbolicLink: () => false };
  const identities = captureSecuritySourceIdentities(paths, inspect);
  assert.equal(identities.size, 2);
  assert.doesNotThrow(() => verifySecuritySourceIdentities(paths, inspect, identities));
  assert.equal(intercepted, 0);
});

test('duplicate path detection ignores forged iterators and Set.add replacements', () => {
  const paths = ['scripts/a.mjs', 'scripts/a.mjs'];
  paths[Symbol.iterator] = function* () { yield 'scripts/a.mjs'; yield 'scripts/b.mjs'; };
  const inspect = path => path === 'scripts'
    ? { isDirectory: () => true, isSymbolicLink: () => false }
    : { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  const add = Set.prototype.add;
  let error;
  let intercepted = 0;
  try {
    Set.prototype.add = () => { intercepted++; throw new Error('untrusted set add'); };
    try { captureSecuritySourceIdentities(paths, inspect); } catch (caught) { error = caught; }
  } finally { Set.prototype.add = add; }
  assert.match(error?.message ?? '', /inventory has duplicates/);
  assert.equal(intercepted, 0);
});

test('security source path validation refuses sparse arrays and forged some methods', () => {
  for (const paths of [Array(1), [42]]) {
    paths.some = () => false;
    let inspected = 0;
    assert.throws(() => validateSecuritySourceTypes(paths, () => { inspected++; }),
      /inventory unavailable/);
    assert.equal(inspected, 0);
  }
});

test('security path snapshots reject inherited entries and accessor indices before inspection', () => {
  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: 'scripts/a.mjs' }));
  const accessor = ['scripts/a.mjs'];
  let reads = 0;
  Object.defineProperty(accessor, '0', { get() { reads++; return 'scripts/a.mjs'; } });
  let inspected = 0;
  for (const paths of [inherited, accessor]) {
    assert.throws(() => validateSecuritySourceTypes(paths, () => { inspected++; }),
      /inventory unavailable/);
  }
  assert.equal(reads, 0);
  assert.equal(inspected, 0);
});

test('security path capture and verification retain the original inventory during callbacks', () => {
  const paths = ['scripts/a.mjs', 'scripts/b.mjs'];
  const inspect = path => {
    paths[1] = 'scripts/replacement.mjs';
    return path === 'scripts'
      ? { isDirectory: () => true, isSymbolicLink: () => false }
      : { dev: 5, ino: path.endsWith('a.mjs') ? 11 : 12, nlink: 1,
          isFile: () => true, isSymbolicLink: () => false };
  };
  const identities = captureSecuritySourceIdentities(paths, inspect);
  assert.deepEqual([...identities.keys()], ['scripts/a.mjs', 'scripts/b.mjs']);
  paths[1] = 'scripts/b.mjs';
  assert.doesNotThrow(() => verifySecuritySourceIdentities(paths, inspect, identities));
});

test('security path inventory length is bounded before any inspection', () => {
  const paths = new Array(100001);
  let inspected = 0;
  assert.throws(() => validateSecuritySourceTypes(paths, () => { inspected++; }),
    /inventory unavailable/);
  assert.equal(inspected, 0);
});

test('security inventory rejects proxy arrays before executing traps', () => {
  let traps = 0;
  const paths = new Proxy(['scripts/a.mjs'], {
    get() { traps++; throw new Error('untrusted get'); },
    getOwnPropertyDescriptor() { traps++; throw new Error('untrusted descriptor'); },
  });
  let inspections = 0;
  const inspect = () => { inspections++; throw new Error('unexpected inspection'); };
  assert.throws(() => validateSecuritySourceTypes(paths, inspect), /inventory unavailable/);
  assert.throws(() => captureSecuritySourceIdentities(paths, inspect), /inventory unavailable/);
  assert.throws(() => verifySecuritySourceIdentities(paths, inspect, new Map()), /inventory unavailable/);
  assert.equal(traps, 0);
  assert.equal(inspections, 0);
});

test('security inventory rejects revoked proxies with controlled diagnostics', () => {
  const { proxy, revoke } = Proxy.revocable(['scripts/a.mjs'], {});
  revoke();
  let inspections = 0;
  assert.throws(() => validateSecuritySourceTypes(proxy, () => { inspections++; }),
    /inventory unavailable/);
  assert.equal(inspections, 0);
});

test('security inventory output descriptors ignore inherited descriptor accessors', () => {
  const original = Object.getOwnPropertyDescriptor(Object.prototype, 'get');
  let reads = 0;
  let identities;
  const inspect = path => path === 'scripts'
    ? { isDirectory: () => true, isSymbolicLink: () => false }
    : { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  try {
    Object.defineProperty(Object.prototype, 'get', {
      __proto__: null, configurable: true,
      get() { reads++; throw new Error('inherited descriptor accessor'); },
    });
    identities = captureSecuritySourceIdentities(['scripts/a.mjs'], inspect);
  } finally {
    if (original) Object.defineProperty(Object.prototype, 'get', original);
    else delete Object.prototype.get;
  }
  assert.equal(reads, 0);
  assert.deepEqual(identities.get('scripts/a.mjs'), { dev: 5, ino: 11 });
});

test('metadata validators reject proxy objects without invoking get traps', () => {
  let traps = 0;
  const metadata = new Proxy({}, {
    get() { traps++; throw new Error('untrusted metadata access'); },
  });
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeEntryShape(metadata), /Invalid test-tree directory entry type metadata/);
  assert.throws(() => validateDependencyManifestTypes(() => metadata), /not a singly linked regular file/);
  assert.throws(() => validateNestedFilesystemTests('/root', () => [metadata]), /Invalid test-tree directory entry type metadata/);
  assert.equal(traps, 0);
});

test('metadata validators reject callable proxy predicates before invocation', () => {
  let traps = 0;
  let calls = 0;
  const proxy = new Proxy(() => false, {
    apply() { traps++; return false; },
  });
  const stat = { isFile() { calls++; return true; }, isDirectory: () => false, isSymbolicLink: proxy };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeEntryShape(stat), /Invalid test-tree directory entry type metadata/);
  assert.throws(() => validateDependencyManifestTypes(() => stat), /not a singly linked regular file/);
  assert.equal(traps, 0);
  assert.equal(calls, 0);
});

test('metadata validators reject revoked proxies while accepting ordinary metadata', () => {
  const { proxy, revoke } = Proxy.revocable({}, {});
  revoke();
  assert.throws(() => validateTestTreeStatType(proxy, 'file'), /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeEntryShape(proxy), /Invalid test-tree directory entry type metadata/);
  const stat = { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.deepEqual(validateTestTreeEntryShape(stat), { directory: false, file: true, symbolicLink: false });
});

test('metadata prototype guard refuses indirect proxies without executing traps', () => {
  let traps = 0;
  const proxy = new Proxy({}, {
    get() { traps++; throw new Error('untrusted inherited property'); },
    getPrototypeOf() { traps++; throw new Error('untrusted prototype'); },
  });
  const metadata = Object.create(Object.create(proxy));
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeEntryShape(metadata), /Invalid test-tree directory entry type metadata/);
  assert.throws(() => validateNestedFilesystemTests('/root', () => [metadata]), /Invalid test-tree directory entry type metadata/);
  assert.equal(traps, 0);
});

test('metadata predicate prototype guard rejects indirect callable proxy chains', () => {
  let traps = 0;
  let calls = 0;
  const predicate = () => { calls++; return true; };
  Object.setPrototypeOf(predicate, new Proxy(Function.prototype, {
    getPrototypeOf() { traps++; throw new Error('untrusted function prototype'); },
  }));
  const metadata = { isFile: predicate, isDirectory: () => false, isSymbolicLink: () => false };
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Invalid test-tree filesystem type metadata/);
  assert.throws(() => validateTestTreeEntryShape(metadata), /Invalid test-tree directory entry type metadata/);
  assert.equal(traps, 0);
  assert.equal(calls, 0);
});

test('metadata prototype traversal is bounded and retains its captured intrinsic', () => {
  let prototype = null;
  for (let i = 0; i < 65; i++) prototype = Object.create(prototype);
  const deep = Object.assign(Object.create(prototype), {
    isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false,
  });
  assert.throws(() => validateTestTreeStatType(deep, 'file'), /Invalid test-tree filesystem type metadata/);
  const ordinary = { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false };
  const original = Object.getPrototypeOf;
  let intercepted = 0;
  let result;
  try {
    Object.getPrototypeOf = () => { intercepted++; throw new Error('untrusted prototype lookup'); };
    result = validateTestTreeStatType(ordinary, 'file');
  } finally { Object.getPrototypeOf = original; }
  assert.equal(result, true);
  assert.equal(intercepted, 0);
});

test('metadata getter cannot introduce a proxy prototype before subsequent reads', () => {
  let traps = 0;
  let reads = 0;
  const proxy = new Proxy({}, {
    get() { traps++; throw new Error('untrusted proxy read'); },
    getPrototypeOf() { traps++; throw new Error('untrusted proxy prototype'); },
  });
  const metadata = {
    get isDirectory() {
      reads++;
      Object.setPrototypeOf(this, proxy);
      return () => false;
    },
  };
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Unsafe metadata prototype chain/);
  assert.equal(reads, 1);
  assert.equal(traps, 0);
});

test('metadata descriptor resolution refuses callable proxy getters', () => {
  let traps = 0;
  const getter = new Proxy(() => () => true, {
    apply() { traps++; throw new Error('untrusted getter'); },
  });
  const metadata = { isDirectory: () => false, isSymbolicLink: () => false };
  Object.defineProperty(metadata, 'isFile', { get: getter });
  assert.throws(() => validateTestTreeEntryShape(metadata), /Unsafe metadata accessor/);
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Unsafe metadata accessor/);
  assert.equal(traps, 0);
});

test('metadata descriptor resolution preserves inherited getter receiver and single reads', () => {
  let reads = 0;
  const prototype = {
    get isFile() {
      reads++;
      assert.equal(this.marker, 'receiver');
      return function () { return this.marker === 'receiver'; };
    },
    isDirectory: () => false,
    isSymbolicLink: () => false,
  };
  const metadata = Object.assign(Object.create(prototype), { marker: 'receiver' });
  assert.equal(validateTestTreeStatType(metadata, 'file'), true);
  assert.deepEqual(validateTestTreeEntryShape(metadata), { directory: false, file: true, symbolicLink: false });
  assert.equal(reads, 2);
});

test('recursive scan rejects a name getter that introduces a proxy chain', () => {
  let traps = 0;
  const proxy = new Proxy({}, {
    get() { traps++; throw new Error('untrusted name chain'); },
  });
  const entry = {
    get name() { Object.setPrototypeOf(this, proxy); return 'fixture.json'; },
    isFile: () => true,
    isDirectory: () => false,
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry]), /Unsafe metadata prototype chain/);
  assert.equal(traps, 0);
});

test('numeric metadata access rejects callable proxy getters before invocation', () => {
  let traps = 0;
  const stat = { ino: 11, isDirectory: () => true, isSymbolicLink: () => false };
  Object.defineProperty(stat, 'dev', { get: new Proxy(() => 5, {
    apply() { traps++; return 5; },
  }) });
  assert.throws(() => captureTestRootIdentity(stat), /Unsafe metadata accessor/);
  assert.equal(traps, 0);
});

test('numeric metadata getter cannot introduce an unchecked proxy prototype', () => {
  let traps = 0;
  const proxy = new Proxy({}, { get() { traps++; throw new Error('untrusted metadata read'); } });
  const stat = {
    get dev() { Object.setPrototypeOf(this, proxy); return 5; },
    ino: 11, isDirectory: () => true, isSymbolicLink: () => false,
  };
  assert.throws(() => captureTestRootIdentity(stat), /Unsafe metadata prototype chain/);
  assert.equal(traps, 0);
});

test('predicate invocation rejects a newly introduced proxy chain before another predicate runs', () => {
  let traps = 0;
  let calls = 0;
  const proxy = new Proxy({}, { get() { traps++; throw new Error('untrusted metadata read'); } });
  const stat = {
    isFile() { Object.setPrototypeOf(this, proxy); return true; },
    isSymbolicLink() { calls++; return false; },
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /Unsafe metadata prototype chain/);
  assert.equal(traps, 0);
  assert.equal(calls, 0);
});

test('inode alias detection uses the same validated values for its key', () => {
  let devReads = 0;
  let inoReads = 0;
  const identity = {
    get dev() { return ++devReads === 1 ? 5 : 99; },
    get ino() { return ++inoReads === 1 ? 11 : 99; },
  };
  const directories = new Map([['/root', { dev: 5, ino: 11 }]]);
  const files = new Map([['/root/file', identity]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inode alias/);
  assert.equal(devReads, 1);
  assert.equal(inoReads, 1);
});

test('inode alias detection rejects proxy identities before property access', () => {
  let traps = 0;
  const identity = new Proxy({ dev: 5, ino: 12 }, {
    get() { traps++; throw new Error('untrusted identity read'); },
    getPrototypeOf() { traps++; throw new Error('untrusted identity prototype'); },
  });
  const directories = new Map([['/root', { dev: 5, ino: 11 }]]);
  const files = new Map([['/root/file', identity]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /Invalid test-tree inode identity/);
  assert.equal(traps, 0);
});

test('inode alias detection rejects a proxy numeric accessor without invocation', () => {
  let traps = 0;
  const identity = { ino: 12 };
  Object.defineProperty(identity, 'dev', {
    get: new Proxy(() => 5, { apply() { traps++; return 5; } }),
  });
  const directories = new Map([['/root', { dev: 5, ino: 11 }]]);
  const files = new Map([['/root/file', identity]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /Unsafe metadata accessor/);
  assert.equal(traps, 0);
});

test('identity verification detects same-size replacement during metadata reads', () => {
  for (const verify of [verifyTestTreeFileIdentities, verifyTestTreeDirectoryIdentities]) {
    const expected = new Map([['/root/a', { dev: 5, ino: 11 }]]);
    const observed = new Map();
    observed.set('/root/a', {
      get dev() {
        observed.set('/root/a', { dev: 5, ino: 11 });
        return 5;
      },
      ino: 11,
    });
    assert.throws(() => verify(expected, observed), /inventory changed/);
  }
});

test('inode alias verification retains entries deleted during another identity getter', () => {
  const files = new Map([['/root/file', { dev: 5, ino: 11 }]]);
  const directories = new Map([['/root', {
    get dev() { files.delete('/root/file'); return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inode alias/);
});

test('inode alias verification rejects inventory growth during metadata reads', () => {
  const files = new Map();
  const directories = new Map([['/root', {
    get dev() { files.set('/root/file', { dev: 5, ino: 12 }); return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inventory changed/);
});

test('identity inventory size is bounded before metadata reads', () => {
  let reads = 0;
  const identity = { get dev() { reads++; return 5; }, ino: 11 };
  const directories = new Map();
  for (let i = 0; i < 100001; i++) directories.set('/root/' + i, identity);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, new Map()), /inventory exceeds limit/);
  assert.equal(reads, 0);
});

test('identity comparisons preserve baseline values before observed getters execute', () => {
  for (const verify of [verifyTestTreeFileIdentities, verifyTestTreeDirectoryIdentities]) {
    const baseline = { dev: 5, ino: 11 };
    const expected = new Map([['/root/a', baseline]]);
    const observed = new Map([['/root/a', {
      get dev() { baseline.ino = 99; return 5; },
      ino: 99,
    }]]);
    assert.throws(() => verify(expected, observed), /identity changed/);
  }
});

test('inode alias snapshots preserve earlier values against later object mutation', () => {
  const identity = { dev: 5, ino: 11 };
  const directories = new Map([['/root', identity]]);
  const files = new Map([['/root/file', {
    get dev() { identity.ino = 99; return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inode alias/);
});

test('numeric identity snapshots read each field once per register', () => {
  let reads = 0;
  const makeIdentity = () => ({
    get dev() { reads++; return 5; },
    get ino() { reads++; return 11; },
  });
  const expected = new Map([['/root/a', makeIdentity()]]);
  const observed = new Map([['/root/a', makeIdentity()]]);
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(expected, observed));
  assert.equal(reads, 4);
});

test('identity descriptor preparation preserves observed data before baseline getter mutation', () => {
  for (const verify of [verifyTestTreeFileIdentities, verifyTestTreeDirectoryIdentities]) {
    const current = { dev: 5, ino: 99 };
    const expected = new Map([['/root/a', {
      get dev() { current.ino = 11; return 5; },
      ino: 11,
    }]]);
    const observed = new Map([['/root/a', current]]);
    assert.throws(() => verify(expected, observed), /identity changed/);
  }
});

test('inode descriptor preparation preserves later register data before earlier getters', () => {
  const identity = { dev: 5, ino: 11 };
  const directories = new Map([['/root', {
    get dev() { identity.ino = 99; return 5; },
    ino: 11,
  }]]);
  const files = new Map([['/root/file', identity]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /inode alias/);
});

test('identity descriptor preparation pins getter references across register entries', () => {
  let originalReads = 0;
  let replacementReads = 0;
  const current = { dev: 5, get ino() { originalReads++; return 99; } };
  const expected = new Map([['/root/a', {
    get dev() {
      Object.defineProperty(current, 'ino', {
        configurable: true, get() { replacementReads++; return 11; },
      });
      return 5;
    },
    ino: 11,
  }]]);
  assert.throws(() => verifyTestTreeFileIdentities(expected, new Map([['/root/a', current]])), /identity changed/);
  assert.equal(originalReads, 1);
  assert.equal(replacementReads, 0);
});

test('identity descriptor preparation refuses later proxy accessors before any getter executes', () => {
  let reads = 0;
  let traps = 0;
  const expected = new Map([['/root/a', { get dev() { reads++; return 5; }, ino: 11 }]]);
  const current = { ino: 11 };
  Object.defineProperty(current, 'dev', { get: new Proxy(() => 5, {
    apply() { traps++; return 5; },
  }) });
  assert.throws(() => verifyTestTreeFileIdentities(expected, new Map([['/root/a', current]])), /Unsafe metadata accessor/);
  assert.equal(reads, 0);
  assert.equal(traps, 0);
});

test('identity descriptor reconciliation rejects data changes after matching values are captured', () => {
  for (const verify of [verifyTestTreeFileIdentities, verifyTestTreeDirectoryIdentities]) {
    const baseline = { dev: 5, ino: 11 };
    const expected = new Map([['/root/a', baseline]]);
    const observed = new Map([['/root/a', {
      get dev() { baseline.ino = 99; return 5; },
      ino: 11,
    }]]);
    assert.throws(() => verify(expected, observed), /identity descriptor changed/);
  }
});

test('identity descriptor reconciliation detects changed attributes without value changes', () => {
  const identity = { dev: 5, ino: 11 };
  const expected = new Map([['/root/a', identity]]);
  const observed = new Map([['/root/a', {
    get dev() { Object.defineProperty(identity, 'ino', { enumerable: false }); return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed), /identity descriptor changed/);
});

test('identity descriptor reconciliation detects replacement getters and setters', () => {
  for (const key of ['get', 'set']) {
    const identity = { dev: 5, get ino() { return 11; }, set ino(value) {} };
    const expected = new Map([['/root/a', identity]]);
    const observed = new Map([['/root/a', {
      get dev() { Object.defineProperty(identity, 'ino', { [key]: () => 11 }); return 5; },
      ino: 11,
    }]]);
    assert.throws(() => verifyTestTreeDirectoryIdentities(expected, observed), /identity descriptor changed/);
  }
});

test('inode reconciliation detects a change of descriptor owner with identical values', () => {
  const identity = Object.create({ dev: 5, ino: 11 });
  const directories = new Map([['/root', identity]]);
  const files = new Map([['/root/file', {
    get dev() { Object.setPrototypeOf(identity, { dev: 5, ino: 11 }); return 5; },
    ino: 12,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /identity descriptor changed/);
});

test('descriptor reconciliation does not invoke stable getters a second time', () => {
  let reads = 0;
  const makeIdentity = () => ({
    get dev() { reads++; return 5; },
    get ino() { reads++; return 11; },
  });
  const expected = new Map([['/root/a', makeIdentity()]]);
  const observed = new Map([['/root/a', makeIdentity()]]);
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(expected, observed));
  assert.equal(reads, 4);
});

test('prototype lineage reconciliation detects intermediate replacement with unchanged descriptor owners', () => {
  for (const verify of [verifyTestTreeFileIdentities, verifyTestTreeDirectoryIdentities]) {
    const owner = { dev: 5, ino: 11 };
    const identity = Object.create(Object.create(owner));
    const expected = new Map([['/root/a', identity]]);
    const observed = new Map([['/root/a', {
      get dev() { Object.setPrototypeOf(identity, Object.create(owner)); return 5; },
      ino: 11,
    }]]);
    assert.throws(() => verify(expected, observed), /prototype lineage/);
  }
});

test('prototype lineage reconciliation detects terminal prototype changes despite own identity values', () => {
  const identity = { dev: 5, ino: 11 };
  const directories = new Map([['/root', identity]]);
  const files = new Map([['/root/file', {
    get dev() { Object.setPrototypeOf(identity, null); return 5; },
    ino: 12,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /prototype lineage/);
});

test('prototype lineage reconciliation rejects a late proxy without executing its traps', () => {
  let traps = 0;
  const identity = { dev: 5, ino: 11 };
  const proxy = new Proxy({}, {
    get() { traps++; throw new Error('unexpected get'); },
    getPrototypeOf() { traps++; throw new Error('unexpected prototype'); },
  });
  const expected = new Map([['/root/a', identity]]);
  const observed = new Map([['/root/a', {
    get dev() { Object.setPrototypeOf(identity, proxy); return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed), /prototype lineage/);
  assert.equal(traps, 0);
});

test('prototype lineage reconciliation accepts stable inherited and null-prototype identities', () => {
  const owner = Object.assign(Object.create(null), { dev: 5, ino: 11 });
  const expected = new Map([['/root/a', Object.create(Object.create(owner))]]);
  const observed = new Map([['/root/a', Object.assign(Object.create(null), { dev: 5, ino: 11 })]]);
  assert.doesNotThrow(() => verifyTestTreeDirectoryIdentities(expected, observed));
  assert.doesNotThrow(() => verifyTestTreeFileIdentities(expected, observed));
});

test('accessor lineage gate refuses a getter whose prototype changes before invocation', () => {
  let reads = 0;
  const getter = function () { reads++; return 11; };
  const observedIdentity = { dev: 5 };
  Object.defineProperty(observedIdentity, 'ino', { get: getter });
  const expected = new Map([['/root/a', {
    get dev() { Object.setPrototypeOf(getter, Object.create(Function.prototype)); return 5; },
    ino: 11,
  }]]);
  const observed = new Map([['/root/a', observedIdentity]]);
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed), /accessor lineage/);
  assert.equal(reads, 0);
});

test('accessor lineage reconciliation detects a previously invoked getter prototype change', () => {
  const getter = function () { return 11; };
  const baseline = { dev: 5 };
  Object.defineProperty(baseline, 'ino', { get: getter });
  const expected = new Map([['/root/a', baseline]]);
  const observed = new Map([['/root/a', {
    get dev() { Object.setPrototypeOf(getter, null); return 5; },
    ino: 11,
  }]]);
  assert.throws(() => verifyTestTreeDirectoryIdentities(expected, observed), /identity descriptor changed/);
});

test('accessor lineage reconciliation detects setter prototype changes without executing setters', () => {
  let writes = 0;
  const setter = function () { writes++; };
  const identity = { dev: 5 };
  Object.defineProperty(identity, 'ino', { get() { return 11; }, set: setter });
  const directories = new Map([['/root', identity]]);
  const files = new Map([['/root/file', {
    get dev() { Object.setPrototypeOf(setter, null); return 5; },
    ino: 12,
  }]]);
  assert.throws(() => verifyUniqueTestTreeInodes(directories, files), /identity descriptor changed/);
  assert.equal(writes, 0);
});

test('accessor preparation refuses proxy setters without invoking any getter or proxy trap', () => {
  let reads = 0;
  let traps = 0;
  const identity = { dev: 5 };
  Object.defineProperty(identity, 'ino', {
    get() { reads++; return 11; },
    set: new Proxy(() => {}, {
      apply() { traps++; },
      getPrototypeOf() { traps++; throw new Error('unexpected trap'); },
    }),
  });
  const expected = new Map([['/root/a', identity]]);
  const observed = new Map([['/root/a', { dev: 5, ino: 11 }]]);
  assert.throws(() => verifyTestTreeFileIdentities(expected, observed), /Unsafe metadata accessor/);
  assert.equal(reads, 0);
  assert.equal(traps, 0);
});

test('stat predicate lineage gate refuses a later predicate changed by the first callback', () => {
  let calls = 0;
  const symbolic = () => { calls++; return false; };
  const stat = {
    isFile() { Object.setPrototypeOf(symbolic, null); return true; },
    isSymbolicLink: symbolic,
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate prototype lineage changed/);
  assert.equal(calls, 0);
});

test('Dirent predicate lineage gate detects changes to an earlier predicate', () => {
  const directory = () => false;
  const entry = {
    isDirectory: directory,
    isFile() { Object.setPrototypeOf(directory, null); return true; },
  };
  assert.throws(() => validateTestTreeEntryShape(entry), /predicate prototype lineage changed/);
});

test('predicate lineage gate detects mutation during the final optional predicate', () => {
  const file = () => true;
  const stat = {
    isFile: file,
    isSymbolicLink: () => false,
    isDirectory() { Object.setPrototypeOf(file, Object.create(Function.prototype)); return false; },
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate prototype lineage changed/);
});

test('predicate lineage gate preserves stable custom and optional predicate prototypes', () => {
  const file = () => true;
  Object.setPrototypeOf(file, null);
  const stat = { isFile: file, isSymbolicLink: () => false };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.deepEqual(validateTestTreeEntryShape({ isFile: file, isDirectory: () => false }),
    { directory: false, file: true, symbolicLink: false });
});

test('predicate descriptor preparation preserves original data methods across getter mutation', () => {
  for (const validate of [
    metadata => validateTestTreeStatType(metadata, 'file'),
    metadata => validateTestTreeEntryShape(metadata),
  ]) {
    let replacements = 0;
    const metadata = {
      get isDirectory() {
        this.isFile = () => { replacements++; return true; };
        return () => false;
      },
      isFile: () => false,
      isSymbolicLink: () => false,
    };
    assert.throws(() => validate(metadata), /predicate descriptor changed/);
    assert.equal(replacements, 0);
  }
});

test('predicate preparation pins later getter before earlier accessor replaces it', () => {
  let originalReads = 0;
  let replacementReads = 0;
  const metadata = {
    get isDirectory() {
      Object.defineProperty(this, 'isFile', {
        configurable: true, get() { replacementReads++; return () => true; },
      });
      return () => false;
    },
    get isFile() { originalReads++; return () => false; },
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /predicate descriptor changed/);
  assert.equal(originalReads, 0);
  assert.equal(replacementReads, 0);
});

test('predicate descriptor preparation rejects later proxy getters before any accessor runs', () => {
  let reads = 0;
  let traps = 0;
  const metadata = {
    get isDirectory() { reads++; return () => false; },
    isSymbolicLink: () => false,
  };
  Object.defineProperty(metadata, 'isFile', {
    get: new Proxy(() => () => true, { apply() { traps++; return () => true; } }),
  });
  assert.throws(() => validateTestTreeStatType(metadata, 'file'), /Unsafe metadata accessor/);
  assert.throws(() => validateTestTreeEntryShape(metadata), /Unsafe metadata accessor/);
  assert.equal(reads, 0);
  assert.equal(traps, 0);
});

test('predicate descriptor preparation preserves absent optional methods despite accessor injection', () => {
  let calls = 0;
  const entry = {
    get isDirectory() {
      this.isSymbolicLink = () => { calls++; return true; };
      return () => false;
    },
    isFile: () => true,
  };
  assert.throws(() => validateTestTreeEntryShape(entry), /predicate descriptor changed/);
  assert.equal(calls, 0);
});

test('predicate reconciliation detects changed descriptor attributes', () => {
  const stat = {
    isFile() { Object.defineProperty(this, 'isSymbolicLink', { enumerable: false }); return true; },
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate descriptor changed/);
});

test('predicate reconciliation detects inherited descriptor owner substitution', () => {
  const symbolic = () => false;
  const stat = Object.create({ isSymbolicLink: symbolic });
  stat.isFile = function () { Object.setPrototypeOf(this, { isSymbolicLink: symbolic }); return true; };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate descriptor changed/);
});

test('predicate reconciliation does not repeat stable accessor reads', () => {
  let reads = 0;
  const stat = {
    get isFile() { reads++; return () => true; },
    get isSymbolicLink() { reads++; return () => false; },
  };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.equal(reads, 2);
});

test('receiver lineage detects intermediate replacement during predicate getter extraction', () => {
  for (const validate of [
    metadata => validateTestTreeStatType(metadata, 'file'),
    metadata => validateTestTreeEntryShape(metadata),
  ]) {
    let calls = 0;
    const owner = { isFile() { calls++; return true; }, isSymbolicLink: () => false };
    const metadata = Object.create(Object.create(owner));
    Object.defineProperty(metadata, 'isDirectory', {
      get() { Object.setPrototypeOf(this, Object.create(owner)); return () => false; },
    });
    assert.throws(() => validate(metadata), /receiver prototype lineage/);
    assert.equal(calls, 0);
  }
});

test('receiver lineage detects intermediate replacement during stat predicate invocation', () => {
  let calls = 0;
  const owner = { isSymbolicLink() { calls++; return false; } };
  const stat = Object.create(Object.create(owner));
  stat.isFile = function () { Object.setPrototypeOf(this, Object.create(owner)); return true; };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /receiver prototype lineage/);
  assert.equal(calls, 0);
});

test('receiver lineage detects terminal changes during the final Dirent predicate', () => {
  const entry = {
    isDirectory: () => false,
    isFile: () => true,
    isSymbolicLink() { Object.setPrototypeOf(this, null); return false; },
  };
  assert.throws(() => validateTestTreeEntryShape(entry), /receiver prototype lineage/);
});

test('receiver lineage retains compatibility with stable inherited and null-prototype metadata', () => {
  const owner = Object.assign(Object.create(null), {
    isDirectory: () => false, isFile: () => true, isSymbolicLink: () => false,
  });
  const stat = Object.create(Object.create(owner));
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.deepEqual(validateTestTreeEntryShape(owner),
    { directory: false, file: true, symbolicLink: false });
});

test('cross-getter lineage detects mutation of a predicate returned by an earlier getter', () => {
  for (const validate of [
    metadata => validateTestTreeStatType(metadata, 'file'),
    metadata => validateTestTreeEntryShape(metadata),
  ]) {
    let calls = 0;
    const directory = () => { calls++; return false; };
    const metadata = {
      get isDirectory() { return directory; },
      get isFile() { Object.setPrototypeOf(directory, null); return () => true; },
      isSymbolicLink: () => false,
    };
    assert.throws(() => validate(metadata), /predicate prototype lineage changed/);
    assert.equal(calls, 0);
  }
});

test('cross-getter lineage detects changes to data predicates before their extraction position', () => {
  let calls = 0;
  const file = () => { calls++; return true; };
  const stat = {
    get isDirectory() { Object.setPrototypeOf(file, null); return () => false; },
    isFile: file,
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate prototype lineage changed/);
  assert.equal(calls, 0);
});

test('cross-getter lineage rejects rehabilitation of an initially unsafe data predicate', () => {
  let traps = 0;
  const file = () => true;
  Object.setPrototypeOf(file, new Proxy({}, {
    getPrototypeOf() { traps++; throw new Error('unexpected trap'); },
  }));
  const stat = {
    get isDirectory() { Object.setPrototypeOf(file, Function.prototype); return () => false; },
    isFile: file,
    isSymbolicLink: () => false,
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate prototype lineage changed/);
  assert.equal(traps, 0);
});

test('cross-getter lineage preserves stable accessor results and single reads', () => {
  let reads = 0;
  const stat = {
    get isDirectory() { reads++; return () => false; },
    get isFile() { reads++; return () => true; },
    get isSymbolicLink() { reads++; return () => false; },
  };
  assert.equal(validateTestTreeStatType(stat, 'file'), true);
  assert.equal(reads, 3);
});

test('predicate transaction rejects final callback descriptor mutation before acceptance', () => {
  const stat = {
    isFile: () => true,
    isSymbolicLink: () => false,
    isDirectory() {
      Object.defineProperty(this, 'isFile', { writable: false });
      return false;
    },
  };
  assert.throws(() => validateTestTreeStatType(stat, 'file'), /predicate descriptor changed/);
});

test('predicate transaction keeps receiver binding and invokes each stable callback once', () => {
  let reads = 0;
  let calls = 0;
  const metadata = {
    marker: true,
    get isDirectory() { reads++; return function () { calls++; assert.equal(this, metadata); return false; }; },
    get isFile() { reads++; return function () { calls++; assert.equal(this, metadata); return this.marker; }; },
    get isSymbolicLink() { reads++; return function () { calls++; assert.equal(this, metadata); return false; }; },
  };
  assert.equal(validateTestTreeStatType(metadata, 'file'), true);
  assert.equal(reads, 3);
  assert.equal(calls, 3);
  assert.deepEqual(validateTestTreeEntryShape(metadata), { directory: false, file: true, symbolicLink: false });
  assert.equal(reads, 6);
  assert.equal(calls, 6);
});

test('predicate transaction rejects mutation of getter lineage during predicate invocation', () => {
  const getter = function () { return () => false; };
  const entry = {
    isDirectory() { Object.setPrototypeOf(getter, null); return false; },
    isFile: () => true,
  };
  Object.defineProperty(entry, 'isSymbolicLink', { get: getter });
  assert.throws(() => validateTestTreeEntryShape(entry), /predicate descriptor changed/);
});

test('unified identity transaction rejects numeric descriptor changes during type predicates', () => {
  for (const [record, kind] of [
    [recordTestTreeDirectoryIdentity, 'directory'],
    [recordTestTreeFileIdentity, 'file'],
  ]) {
    const identities = new Map();
    const metadata = {
      dev: 5, ino: 11, nlink: 1,
      isDirectory() { if (kind === 'directory') this.ino = 99; return kind === 'directory'; },
      isFile() { if (kind === 'file') this.nlink = 2; return kind === 'file'; },
      isSymbolicLink: () => false,
    };
    assert.throws(() => record(identities, '/root/entry', metadata), /numeric metadata descriptor changed/);
    assert.equal(identities.size, 0);
  }
});

test('unified identity transaction rejects predicate substitution during numeric getter extraction', () => {
  const stat = {
    get dev() { this.isDirectory = () => false; return 5; },
    ino: 11, isDirectory: () => true, isSymbolicLink: () => false,
  };
  assert.throws(() => captureTestRootIdentity(stat), /predicate descriptor changed/);
});

test('unified identity transaction detects numeric getter replacement before extraction', () => {
  let reads = 0;
  const stat = {
    dev: 5, get ino() { reads++; return 11; },
    get isDirectory() {
      Object.defineProperty(this, 'ino', { get() { reads++; return 99; } });
      return () => true;
    },
    isSymbolicLink: () => false,
  };
  assert.throws(() => captureTestRootIdentity(stat), /numeric metadata descriptor changed/);
  assert.equal(reads, 0);
});

test('unified directory identity transaction leaves unused nlink accessor untouched', () => {
  let reads = 0;
  const stat = {
    dev: 5, ino: 11,
    get nlink() { reads++; throw new Error('unexpected nlink read'); },
    isDirectory: () => true, isSymbolicLink: () => false,
  };
  assert.deepEqual(captureTestRootIdentity(stat), { dev: 5, ino: 11 });
  assert.equal(reads, 0);
});

test('unified identity capture rejects numeric descriptor mutation in all remaining primary routes', () => {
  const cases = [
    ['file', inspect => captureDependencyManifestIdentities(inspect)],
    ['directory', inspect => captureSecurityDirectoryIdentities(inspect)],
    ['file', inspect => captureMandatoryTestIdentities([{ name: 'case.test.mjs' }], inspect)],
  ];
  for (const [kind, capture] of cases) {
    assert.throws(() => capture(() => ({
      dev: 5, ino: 11, nlink: 1,
      isDirectory() { if (kind === 'directory') this.ino = 99; return kind === 'directory'; },
      isFile() { if (kind === 'file') this.ino = 99; return kind === 'file'; },
      isSymbolicLink: () => false,
    })), /numeric metadata descriptor changed/);
  }
  let fileInspections = 0;
  assert.throws(() => captureSecuritySourceIdentities(['scripts/example.mjs'], path => {
    if (path === 'scripts') return { isDirectory: () => true, isSymbolicLink: () => false };
    fileInspections++;
    return {
      dev: 5, ino: 11, nlink: 1,
      isFile() { if (fileInspections === 2) this.ino = 99; return true; },
      isSymbolicLink: () => false,
    };
  }), /numeric metadata descriptor changed/);
  assert.equal(fileInspections, 2);
});

test('unified primary file captures reject predicate substitution during numeric extraction', () => {
  for (const capture of [
    inspect => captureDependencyManifestIdentities(inspect),
    inspect => captureMandatoryTestIdentities([{ name: 'case.test.mjs' }], inspect),
  ]) {
    assert.throws(() => capture(() => ({
      get dev() { this.isFile = () => false; return 5; },
      ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false,
    })), /predicate descriptor changed/);
  }
});

test('unified security directory capture leaves unused link count untouched', () => {
  let reads = 0;
  const identities = captureSecurityDirectoryIdentities(() => ({
    dev: 5, ino: 11,
    get nlink() { reads++; throw new Error('unexpected nlink read'); },
    isDirectory: () => true, isSymbolicLink: () => false,
  }));
  assert.equal(identities.size, SECURITY_DIRECTORY_PATHS.length);
  assert.equal(reads, 0);
});

test('unified verification rejects observed numeric descriptor mutation across primary routes', () => {
  const cases = [
    ['file', inspect => verifyDependencyManifestIdentities(inspect,
      new Map(DEPENDENCY_MANIFEST_PATHS.map(path => [path, { dev: 5, ino: 11 }])) )],
    ['directory', inspect => verifySecurityDirectoryIdentities(inspect,
      new Map(SECURITY_DIRECTORY_PATHS.map(path => [path, { dev: 5, ino: 11 }])) )],
    ['file', inspect => verifyMandatoryTestIdentities([{ name: 'case.test.mjs' }], inspect,
      new Map([['case.test.mjs', { dev: 5, ino: 11 }]]))],
    ['directory', inspect => verifyTestRootIdentity(inspect(), { dev: 5, ino: 11 })],
  ];
  for (const [kind, verify] of cases) {
    assert.throws(() => verify(() => ({
      dev: 5, ino: 99, nlink: 1,
      isDirectory() { if (kind === 'directory') this.ino = 11; return kind === 'directory'; },
      isFile() { if (kind === 'file') this.ino = 11; return kind === 'file'; },
      isSymbolicLink: () => false,
    })), /numeric metadata descriptor changed/);
  }
});

test('unified tracked source verification rejects mutation in the identity inspection', () => {
  let inspections = 0;
  assert.throws(() => verifySecuritySourceIdentities(['scripts/example.mjs'], path => {
    if (path === 'scripts') return { isDirectory: () => true, isSymbolicLink: () => false };
    inspections++;
    return {
      dev: 5, ino: 99, nlink: 1,
      isFile() { if (inspections === 2) this.ino = 11; return true; },
      isSymbolicLink: () => false,
    };
  }, new Map([['scripts/example.mjs', { dev: 5, ino: 11 }]])), /numeric metadata descriptor changed/);
  assert.equal(inspections, 2);
});

test('unified root verification detects predicate substitution during numeric extraction', () => {
  assert.throws(() => verifyTestRootIdentity({
    get dev() { this.isDirectory = () => false; return 5; },
    ino: 11, isDirectory: () => true, isSymbolicLink: () => false,
  }, { dev: 5, ino: 11 }), /predicate descriptor changed/);
});

test('expected identity baseline rejects reference mutation during inspection', () => {
  const cases = [
    [DEPENDENCY_MANIFEST_PATHS, 'file', (inspect, map) => verifyDependencyManifestIdentities(inspect, map)],
    [SECURITY_DIRECTORY_PATHS, 'directory', (inspect, map) => verifySecurityDirectoryIdentities(inspect, map)],
    [['case.test.mjs'], 'file', (inspect, map) => verifyMandatoryTestIdentities([{ name: 'case.test.mjs' }], inspect, map)],
  ];
  for (const [paths, kind, verify] of cases) {
    const baseline = { dev: 5, ino: 11 };
    const identities = new Map(paths.map(path => [path, baseline]));
    assert.throws(() => verify(() => {
      baseline.ino = 99;
      return { dev: 5, ino: 99, nlink: 1,
        isFile: () => kind === 'file', isDirectory: () => kind === 'directory',
        isSymbolicLink: () => false };
    }, identities), /identity (?:descriptor )?changed/);
  }
});

test('tracked source baseline precedes preflight inspection', () => {
  const baseline = { dev: 5, ino: 11 };
  const identities = new Map([['scripts/example.mjs', baseline]]);
  assert.throws(() => verifySecuritySourceIdentities(['scripts/example.mjs'], path => {
    baseline.ino = 99;
    return { dev: 5, ino: 99, nlink: 1, isDirectory: () => path === 'scripts',
      isFile: () => path !== 'scripts', isSymbolicLink: () => false };
  }, identities), /identity (?:descriptor )?changed/);
});

test('expected baseline reconciliation rejects same-size map replacement', () => {
  const identities = new Map([['case.test.mjs', { dev: 5, ino: 11 }]]);
  assert.throws(() => verifyMandatoryTestIdentities([{ name: 'case.test.mjs' }], () => {
    identities.set('case.test.mjs', { dev: 5, ino: 11 });
    return { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }, identities), /inventory changed/);
});

test('root baseline rejects mutation during observed predicate execution', () => {
  const expected = { dev: 5, ino: 11 };
  assert.throws(() => verifyTestRootIdentity({
    dev: 5, ino: 99,
    isDirectory() { expected.ino = 99; return true; },
    isSymbolicLink: () => false,
  }, expected), /identity (?:descriptor )?changed/);
});

test('root baseline reconciliation rejects persistent mutation even if captured values match', () => {
  const expected = { dev: 5, ino: 11 };
  assert.throws(() => verifyTestRootIdentity({
    dev: 5, ino: 11,
    isDirectory() { expected.ino = 99; return true; },
    isSymbolicLink: () => false,
  }, expected), /identity descriptor changed/);
});

test('baseline transaction stops before predicates after an inspection mutates the reference', () => {
  let calls = 0;
  const baseline = { dev: 5, ino: 11 };
  const identities = new Map(DEPENDENCY_MANIFEST_PATHS.map(path => [path, baseline]));
  assert.throws(() => verifyDependencyManifestIdentities(() => {
    baseline.ino = 99;
    return { dev: 5, ino: 11, nlink: 1,
      isFile() { calls++; return true; }, isSymbolicLink: () => false };
  }, identities), /identity descriptor changed/);
  assert.equal(calls, 0);
});

test('baseline transaction stops before a subsequent inspection can restore a changed reference', () => {
  let inspections = 0;
  const baseline = { dev: 5, ino: 11 };
  const identities = new Map([['a.test.mjs', baseline], ['b.test.mjs', { dev: 5, ino: 12 }]]);
  assert.throws(() => verifyMandatoryTestIdentities(
    [{ name: 'a.test.mjs' }, { name: 'b.test.mjs' }], () => {
      inspections++;
      return { dev: 5, ino: inspections === 1 ? 11 : 12, nlink: 1,
        isFile() { baseline.ino = inspections === 1 ? 99 : 11; return true; },
        isSymbolicLink: () => false };
    }, identities), /identity descriptor changed/);
  assert.equal(inspections, 1);
});

test('baseline transaction reconciles descriptors without rereading stable reference getters', () => {
  let reads = 0;
  const identities = new Map([['a.test.mjs', {
    get dev() { reads++; return 5; },
    get ino() { reads++; return 11; },
  }]]);
  assert.doesNotThrow(() => verifyMandatoryTestIdentities([{ name: 'a.test.mjs' }], () => ({
    dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false,
  }), identities));
  assert.equal(reads, 2);
});

test('baseline reconciliation budget rejects oversized verification before inspection or getters', () => {
  let reads = 0;
  let inspections = 0;
  const planned = Array.from({ length: 1000 }, (_, i) => ({ name: 'case-' + i + '.test.mjs' }));
  const identities = new Map(planned.map(({ name }) => [name, {
    get dev() { reads++; return 5; }, ino: 11,
  }]));
  assert.throws(() => verifyMandatoryTestIdentities(planned, () => {
    inspections++;
    throw new Error('unexpected inspection');
  }, identities), /baseline reconciliation budget exceeded/);
  assert.equal(reads, 0);
  assert.equal(inspections, 0);
});

test('tracked source preflight stops before a later inspection can restore baseline mutation', () => {
  let inspections = 0;
  const reference = { dev: 5, ino: 11 };
  const identities = new Map([['scripts/nested/example.mjs', reference]]);
  assert.throws(() => verifySecuritySourceIdentities(['scripts/nested/example.mjs'], () => {
    inspections++;
    reference.ino = inspections === 1 ? 99 : 11;
    return { isDirectory: () => true, isSymbolicLink: () => false };
  }, identities), /identity descriptor changed/);
  assert.equal(inspections, 1);
});

test('tracked source preflight stops after a parent predicate mutates baseline', () => {
  let inspections = 0;
  const reference = { dev: 5, ino: 11 };
  const identities = new Map([['scripts/example.mjs', reference]]);
  assert.throws(() => verifySecuritySourceIdentities(['scripts/example.mjs'], () => {
    inspections++;
    return { isDirectory() { reference.ino = 99; return true; }, isSymbolicLink: () => false };
  }, identities), /identity descriptor changed/);
  assert.equal(inspections, 1);
});

test('frozen public capture maps do not qualify as private runner baselines', () => {
  const planned = [{ name: 'case.test.mjs' }];
  const stat = () => ({
    dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false,
  });
  const identities = Object.freeze(captureMandatoryTestIdentities(planned, stat));
  assert.throws(() => verifyMandatoryTestIdentities(planned, () => {
    identities.set('case.test.mjs', Object.freeze({ dev: 5, ino: 11 }));
    return stat();
  }, identities), /identity inventory changed/);
});

test('public capture maps retain the bounded baseline verification policy', () => {
  const planned = Array.from({ length: 1000 }, (_, i) => ({ name: 'case-' + i + '.test.mjs' }));
  const stat = () => ({
    dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false,
  });
  const identities = captureMandatoryTestIdentities(planned, stat);
  let inspections = 0;
  assert.throws(() => verifyMandatoryTestIdentities(planned, () => {
    inspections++;
    return stat();
  }, identities), /baseline reconciliation budget exceeded/);
  assert.equal(inspections, 0);
});

test('external maps cannot forge private baseline membership via WeakSet prototype replacement', () => {
  const planned = [{ name: 'case.test.mjs' }];
  const identities = new Map([['case.test.mjs', { dev: 5, ino: 11 }]]);
  const original = WeakSet.prototype.has;
  let intercepted = 0;
  let error;
  try {
    WeakSet.prototype.has = () => { intercepted++; return true; };
    try {
      verifyMandatoryTestIdentities(planned, () => {
        identities.set('case.test.mjs', { dev: 5, ino: 11 });
        return { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
      }, identities);
    } catch (caught) { error = caught; }
  } finally { WeakSet.prototype.has = original; }
  assert.match(error?.message ?? '', /identity inventory changed/);
  assert.equal(intercepted, 0);
});

test('public baseline lookalikes retain external descriptor reconciliation', () => {
  const expected = { dev: 5, ino: 11 };
  const identities = new Map([['case.test.mjs', expected]]);
  identities.privateRunner = true;
  identities.values = identities;
  assert.throws(() => verifyMandatoryTestIdentities([{ name: 'case.test.mjs' }], () => {
    expected.ino = 99;
    return { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }, identities), /identity descriptor changed/);
});

test('private baseline probe verifies isolation at 100, 1000 and 4000 records', async () => {
  const { measurePrivateBaselineIsolation } = await import('../scripts/run-tests-bounded.mjs');
  const results = measurePrivateBaselineIsolation();
  assert.deepEqual(results.map(({ size, inspections, rejected }) => ({ size, inspections, rejected })),
    [100, 1000, 4000].map(size => ({ size, inspections: size, rejected: true })));
  assert.ok(Object.isFrozen(results));
  for (const result of results) {
    assert.ok(Object.isFrozen(result));
    assert.deepEqual(Object.keys(result).sort(),
      ['inspections', 'issuanceMs', 'mutationMs', 'rejected', 'size', 'verificationMs']);
    assert.ok(Number.isFinite(result.issuanceMs) && result.issuanceMs >= 0);
    assert.ok(Number.isFinite(result.mutationMs) && result.mutationMs >= 0);
    assert.ok(Number.isFinite(result.verificationMs) && result.verificationMs >= 0);
  }
  console.log('Private baseline timing (diagnostic only):', JSON.stringify(results));
});

test('repeated private baseline measurement retains independent scalar samples', async () => {
  const { measureRepeatedPrivateBaselineIsolation } = await import('../scripts/run-tests-bounded.mjs');
  const trials = measureRepeatedPrivateBaselineIsolation();
  assert.ok(Object.isFrozen(trials));
  assert.equal(trials.length, 3);
  assert.notEqual(trials[0], trials[1]);
  for (const trial of trials) {
    assert.ok(Object.isFrozen(trial));
    assert.deepEqual(trial.map(({ size, inspections, rejected }) => ({ size, inspections, rejected })),
      [100, 1000, 4000].map(size => ({ size, inspections: size, rejected: true })));
    for (const sample of trial) {
      assert.ok(Object.isFrozen(sample));
      for (const key of ['issuanceMs', 'mutationMs', 'verificationMs']) {
        assert.ok(Number.isFinite(sample[key]) && sample[key] >= 0);
      }
    }
  }
  console.log('Private baseline repeated timing (diagnostic only):', JSON.stringify(trials));
});

test('private baseline performance summary matches raw sample extrema and median', async () => {
  const { summarizePrivateBaselinePerformance } = await import('../scripts/run-tests-bounded.mjs');
  const report = summarizePrivateBaselinePerformance();
  assert.ok(Object.isFrozen(report));
  assert.ok(Object.isFrozen(report.trials));
  assert.ok(Object.isFrozen(report.summaries));
  assert.equal(report.trials.length, 3);
  assert.deepEqual(report.summaries.map(summary => summary.size), [100, 1000, 4000]);
  for (const [index, summary] of report.summaries.entries()) {
    assert.ok(Object.isFrozen(summary));
    assert.equal(summary.trials, 3);
    for (const key of ['issuanceMs', 'mutationMs', 'verificationMs']) {
      const expected = report.trials.map(trial => trial[index][key]).sort((a, b) => a - b);
      assert.ok(Object.isFrozen(summary[key]));
      assert.deepEqual(summary[key], { min: expected[0], median: expected[1], max: expected[2] });
      assert.ok(expected.every(value => Number.isFinite(value) && value >= 0));
    }
    assert.equal(summary.verificationMedianUsPerIdentity,
      summary.verificationMs.median * 1000 / summary.size);
    for (const trial of report.trials) {
      assert.equal(trial[index].inspections, summary.size);
      assert.equal(trial[index].rejected, true);
    }
  }
  console.log('Private baseline statistical report (diagnostic only):', JSON.stringify(report));
});

test('linked file preflight rejects link-count mutation during predicate execution', () => {
  const stat = () => ({
    nlink: 2,
    isFile() { this.nlink = 1; return true; },
    isSymbolicLink: () => false,
  });
  assert.throws(() => validateDependencyManifestTypes(stat), /numeric metadata descriptor changed/);
  assert.throws(() => validateTestFileTypes([{ name: 'case.test.mjs' }], stat), /numeric metadata descriptor changed/);
  assert.throws(() => validateSecuritySourceTypes(['scripts/example.mjs'], path =>
    path === 'scripts' ? { isDirectory: () => true, isSymbolicLink: () => false } : stat()),
    /numeric metadata descriptor changed/);
});

test('linked file preflight rejects predicate replacement during link-count extraction', () => {
  const stat = () => ({
    get nlink() { this.isFile = () => false; return 1; },
    isFile: () => true, isSymbolicLink: () => false,
  });
  assert.throws(() => validateDependencyManifestTypes(stat), /predicate descriptor changed/);
  assert.throws(() => validateTestFileTypes([{ name: 'case.test.mjs' }], stat), /predicate descriptor changed/);
});

test('linked file preflight reads link count once and leaves unused identity getters untouched', () => {
  let reads = 0;
  const stat = () => ({
    get dev() { throw new Error('unexpected dev read'); },
    get ino() { throw new Error('unexpected ino read'); },
    get nlink() { reads++; return 1; },
    isFile: () => true, isSymbolicLink: () => false,
  });
  assert.doesNotThrow(() => validateTestFileTypes([{ name: 'case.test.mjs' }], stat));
  assert.equal(reads, 1);
});

test('recursive scanner refuses numeric descriptor mutation during directory entry classification', () => {
  let reads = 0;
  assert.throws(() => validateNestedFilesystemTests('/root', () => { reads++; return []; },
    null, () => ({
      dev: 5, ino: 11,
      isDirectory() { this.ino = 99; return true; },
      isSymbolicLink: () => false,
    })), /numeric metadata descriptor changed/);
  assert.equal(reads, 0);
});

test('recursive scanner refuses file link-count mutation without an observer', () => {
  const entry = { name: 'data.json', isDirectory: () => false, isFile: () => true };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry], () => ({
    nlink: 2, isFile() { this.nlink = 1; return true; }, isSymbolicLink: () => false,
  })), /numeric metadata descriptor changed/);
});

test('recursive scanner refuses numeric descriptor mutation during file exit classification', () => {
  const entry = { name: 'data.json', isDirectory: () => false, isFile: () => true };
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests('/root', () => [entry], () => {
    inspections++;
    const exit = inspections === 2;
    return {
      dev: 5, ino: exit ? 99 : 11, nlink: 1,
      isFile() { if (exit) this.ino = 11; return true; },
      isSymbolicLink: () => false,
    };
  }, null, null, () => {}), /numeric metadata descriptor changed/);
  assert.equal(inspections, 2);
});

test('recursive scanner reads each file identity field once per inspection', () => {
  const entry = { name: 'data.json', isDirectory: () => false, isFile: () => true };
  const reads = { dev: 0, ino: 0, nlink: 0 };
  assert.doesNotThrow(() => validateNestedFilesystemTests('/root', () => [entry], () => ({
    get dev() { reads.dev++; return 5; },
    get ino() { reads.ino++; return 11; },
    get nlink() { reads.nlink++; return 1; },
    isFile: () => true, isSymbolicLink: () => false,
  }), null, null, () => {}));
  assert.deepEqual(reads, { dev: 2, ino: 2, nlink: 2 });
});

test('recursive observers receive frozen validated identity snapshots without rereading metadata', () => {
  const entry = { name: 'data.json', isDirectory: () => false, isFile: () => true };
  const reads = { dir: 0, file: 0 };
  const dir = () => ({ dev: 5, get ino() { reads.dir++; return 10; },
    isDirectory: () => true, isSymbolicLink: () => false });
  const file = () => ({ dev: 5, get ino() { reads.file++; return 11; }, nlink: 1,
    isFile: () => true, isSymbolicLink: () => false });
  let observed = 0;
  validateNestedFilesystemTests('/root', () => [entry], file, dir,
    (path, metadata, identity) => {
      assert.equal(path, '/root');
      assert.notEqual(metadata, identity);
      assert.ok(Object.isFrozen(identity));
      assert.deepEqual(identity, { dev: 5, ino: 10, nlink: undefined });
      observed++;
    },
    (path, metadata, identity) => {
      assert.equal(path, '/root/data.json');
      assert.notEqual(metadata, identity);
      assert.ok(Object.isFrozen(identity));
      assert.deepEqual(identity, { dev: 5, ino: 11, nlink: 1 });
      observed++;
    });
  assert.equal(observed, 2);
  assert.deepEqual(reads, { dir: 2, file: 2 });
});

test('observer identity snapshots retain captured values after source metadata mutation', () => {
  const entry = { name: 'data.json', isDirectory: () => false, isFile: () => true };
  let snapshot;
  let inspections = 0;
  validateNestedFilesystemTests('/root', () => [entry], () => {
    inspections++;
    return { dev: 5, ino: 11, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }, null, null, (_path, metadata, identity) => {
    snapshot = identity;
    metadata.ino = 99;
    assert.equal(snapshot.ino, 11);
    assert.throws(() => { snapshot.ino = 99; }, TypeError);
  });
  assert.equal(inspections, 2);
  assert.equal(snapshot.ino, 11);
});

test('recursive scanner ignores caller iterator overrides and pins directory membership', () => {
  const entries = [
    { name: 'first.json', isDirectory: () => false, isFile: () => true },
    { name: 'second.json', isDirectory: () => false, isFile: () => true },
  ];
  entries[Symbol.iterator] = function* () {};
  const paths = [];
  validateNestedFilesystemTests('/root', () => entries, path => {
    paths.push(path);
    entries.length = 0;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  });
  assert.deepEqual(paths, ['/root/first.json', '/root/second.json']);
});

test('recursive scanner pins later entry names and types before file inspection', () => {
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  const entries = [{ name: 'first.json', isDirectory: () => false, isFile: () => true }, later];
  const paths = [];
  validateNestedFilesystemTests('/root', () => entries, path => {
    paths.push(path);
    later.name = 'replacement.json';
    later.isFile = () => false;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  });
  assert.deepEqual(paths, ['/root/first.json', '/root/second.json']);
});

test('recursive scanner refuses accessor and sparse enumeration slots without executing getters', () => {
  let reads = 0;
  const accessor = [];
  Object.defineProperty(accessor, 0, { get() { reads++; return {}; } });
  for (const entries of [accessor, new Array(1)]) {
    assert.throws(() => validateNestedFilesystemTests('/root', () => entries),
      /Invalid test-tree directory inventory/);
  }
  assert.equal(reads, 0);
});

test('recursive scanner refuses enumeration proxies without invoking traps', () => {
  let traps = 0;
  const entries = new Proxy([], {
    get() { traps++; throw new Error('unexpected get'); },
    getOwnPropertyDescriptor() { traps++; throw new Error('unexpected descriptor'); },
  });
  assert.throws(() => validateNestedFilesystemTests('/root', () => entries),
    /Invalid test-tree directory inventory/);
  assert.equal(traps, 0);
});

test('scanner rejects a name getter changing a later entry before classification', () => {
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  const first = { get name() { later.name = 'changed.json'; return 'first.json'; },
    isDirectory: () => false, isFile: () => true };
  let inspected = 0;
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later],
    () => { inspected++; }), /enumeration entry descriptor changed/);
  assert.equal(inspected, 0);
});

test('scanner rejects a predicate replacing a later predicate before invocation', () => {
  let invoked = 0;
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  const first = { name: 'first.json', isDirectory: () => false,
    isFile() { later.isFile = () => { invoked++; return true; }; return true; } };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later]),
    /enumeration entry descriptor changed/);
  assert.equal(invoked, 0);
});

test('scanner reconciles earlier entries after subsequent classification', () => {
  const first = { name: 'first.json', isDirectory: () => false, isFile: () => true };
  const later = { name: 'second.json', isDirectory: () => false,
    isFile() { first.name = 'changed.json'; return true; } };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later]),
    /enumeration entry descriptor changed/);
});

test('scanner detects cross-entry mutation before a later predicate restores it', () => {
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  let restores = 0;
  const first = { name: 'first.json',
    isDirectory() { later.name = 'changed.json'; return false; },
    isFile() { restores++; later.name = 'second.json'; return true; } };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later]),
    /enumeration entry descriptor changed/);
  assert.equal(restores, 0);
});

test('scanner detects cross-entry mutation between predicate getters', () => {
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  let restores = 0;
  const first = { name: 'first.json',
    get isDirectory() { later.name = 'changed.json'; return () => false; },
    get isFile() { restores++; later.name = 'second.json'; return () => true; } };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later]),
    /enumeration entry descriptor changed/);
  assert.equal(restores, 0);
});

test('scanner bounds cumulative cross-entry reconciliation before file inspections', () => {
  const entries = Array.from({ length: 1001 }, (_, index) => ({
    name: 'fixture-' + index + '.json', isDirectory: () => false, isFile: () => true,
  }));
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests('/root', () => entries, () => {
    inspections++;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }), /enumeration descriptor reconciliation budget exceeded/);
  assert.equal(inspections, 0);
});

test('external scanner cannot select native enumeration with an extra trust argument', () => {
  const later = { name: 'second.json', isDirectory: () => false, isFile: () => true };
  let restored = 0;
  const first = { name: 'first.json',
    isDirectory() { later.name = 'changed.json'; return false; },
    isFile() { restored++; later.name = 'second.json'; return true; } };
  assert.throws(() => validateNestedFilesystemTests('/root', () => [first, later],
    null, null, null, null, true), /enumeration entry descriptor changed/);
  assert.equal(restored, 0);
});

test('external scanner cannot select native enumeration through reader properties', () => {
  const entries = Array.from({ length: 1001 }, (_, index) => ({
    name: 'fixture-' + index + '.json', isDirectory: () => false, isFile: () => true,
  }));
  const reader = function readPrivateScannerEntries() { return entries; };
  reader.privateEnumeration = true;
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests('/root', reader, () => {
    inspections++;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }), /enumeration descriptor reconciliation budget exceeded/);
  assert.equal(inspections, 0);
});

test('native scanner isolation verifies real inventories at three bounded sizes', async () => {
  const { measureNativeScannerIsolation } = await import('../scripts/run-tests-bounded.mjs');
  const samples = measureNativeScannerIsolation();
  assert.ok(Object.isFrozen(samples));
  assert.deepEqual(samples.map(({ size, files, directories, externalBudgetRejected }) =>
    ({ size, files, directories, externalBudgetRejected })), [
    { size: 100, files: 100, directories: 1, externalBudgetRejected: false },
    { size: 1000, files: 1000, directories: 1, externalBudgetRejected: false },
    { size: 4000, files: 4000, directories: 1, externalBudgetRejected: true },
  ]);
  for (const sample of samples) {
    assert.ok(Object.isFrozen(sample));
    assert.deepEqual(Object.keys(sample).sort(),
      ['directories', 'elapsedMs', 'externalBudgetRejected', 'files', 'size']);
    assert.ok(Number.isFinite(sample.elapsedMs) && sample.elapsedMs >= 0);
  }
  console.log('Native scanner isolation timing (diagnostic only):', JSON.stringify(samples));
});

test('native scanner statistics reconcile all repeated measurements', async () => {
  const { summarizeNativeScannerPerformance } = await import('../scripts/run-tests-bounded.mjs');
  const report = summarizeNativeScannerPerformance();
  assert.ok(Object.isFrozen(report));
  assert.ok(Object.isFrozen(report.trials));
  assert.ok(Object.isFrozen(report.summaries));
  assert.equal(report.trials.length, 3);
  assert.deepEqual(report.summaries.map(summary => summary.size), [100, 1000, 4000]);
  for (const [index, summary] of report.summaries.entries()) {
    assert.ok(Object.isFrozen(summary));
    assert.equal(summary.trials, 3);
    const durations = report.trials.map(trial => trial[index].elapsedMs).sort((a, b) => a - b);
    assert.deepEqual([summary.minMs, summary.medianMs, summary.maxMs], durations);
    assert.equal(summary.medianUsPerFile, summary.medianMs * 1000 / summary.size);
    for (const trial of report.trials) {
      assert.ok(Object.isFrozen(trial));
      assert.ok(Object.isFrozen(trial[index]));
      assert.equal(trial[index].files, summary.size);
      assert.equal(trial[index].directories, 1);
      assert.equal(trial[index].externalBudgetRejected, summary.size === 4000);
      assert.ok(Number.isFinite(trial[index].elapsedMs) && trial[index].elapsedMs >= 0);
    }
  }
  console.log('Native scanner statistical report (diagnostic only):', JSON.stringify(report));
});

test('combined performance evidence preserves distinct workloads and reconciles normalized samples', async () => {
  const { summarizeCombinedScannerEvidence } = await import('../scripts/run-tests-bounded.mjs');
  const report = summarizeCombinedScannerEvidence();
  assert.ok(Object.isFrozen(report));
  assert.ok(Object.isFrozen(report.comparisons));
  assert.deepEqual(report.comparisons.map(row => row.size), [100, 1000, 4000]);
  for (const [index, row] of report.comparisons.entries()) {
    assert.ok(Object.isFrozen(row));
    assert.equal(row.baselineUsPerIdentity, report.baseline.summaries[index].verificationMs.median * 1000 / row.size);
    assert.equal(row.nativeUsPerFile, report.native.summaries[index].medianMs * 1000 / row.size);
    for (const trial of report.baseline.trials) {
      assert.equal(trial[index].inspections, row.size);
      assert.equal(trial[index].rejected, true);
    }
    for (const trial of report.native.trials) {
      assert.equal(trial[index].files, row.size);
      assert.equal(trial[index].externalBudgetRejected, row.size === 4000);
    }
  }
  console.log('Combined scanner evidence (diagnostic only):', JSON.stringify(report.comparisons));
});

test('generated test execution plan freezes membership, records and argument vectors', () => {
  const filenames = ['alpha.test.mjs', 'beta.test.ts'];
  const planned = planTestFiles(filenames);
  assert.ok(Object.isFrozen(planned));
  for (const item of planned) {
    assert.ok(Object.isFrozen(item));
    assert.ok(Object.isFrozen(item.args));
  }
  assert.throws(() => { planned[0] = planned[1]; }, TypeError);
  assert.throws(() => { planned[0].name = 'replacement.test.mjs'; }, TypeError);
  assert.throws(() => { planned[0].args[1] = 'tests/replacement.test.mjs'; }, TypeError);
  assert.throws(() => { planned[1].args.push('--help'); }, TypeError);
  filenames[0] = 'replacement.test.mjs';
  assert.deepEqual(planned.map(item => item.name), ['alpha.test.mjs', 'beta.test.ts']);
  assert.deepEqual(planned[0].args, ['--test', 'tests/alpha.test.mjs']);
  assert.deepEqual(planned[1].args, ['--import', 'tsx', '--test', 'tests/beta.test.ts']);
});

test('execution plan validation rejects accessor and proxy records without executing traps', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  const tracked = names.map(name => 'tests/' + name);
  const planned = planTestFiles(names);
  let calls = 0;
  const accessor = { get name() { calls++; return names[0]; }, args: planned[0].args };
  const proxy = new Proxy(planned[0], { getOwnPropertyDescriptor() { calls++; throw new Error('trap'); } });
  for (const record of [accessor, proxy]) {
    assert.throws(() => validateTestInventorySnapshot([record, planned[1]], names, tracked), /inventory changed/);
  }
  assert.equal(calls, 0);
});

test('execution plan validation rejects forged arguments despite matching names', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  const tracked = names.map(name => 'tests/' + name);
  const planned = planTestFiles(names);
  const forged = { name: names[0], args: ['--test', 'tests/replacement.test.mjs'] };
  assert.throws(() => validateTestInventorySnapshot([forged, planned[1]], names, tracked), /inventory changed/);
  assert.throws(() => validateTrackedTestInventory([forged, planned[1]], tracked), /inventory changed/);
});

test('execution plan validation ignores caller serialization and iterator overrides', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  const tracked = names.map(name => 'tests/' + name);
  const planned = [...planTestFiles(names)];
  let calls = 0;
  planned.toJSON = () => { calls++; throw new Error('serialization'); };
  planned[Symbol.iterator] = () => { calls++; throw new Error('iterator'); };
  names.filter = () => { calls++; throw new Error('filter'); };
  tracked.some = () => { calls++; throw new Error('some'); };
  assert.doesNotThrow(() => validateTestInventorySnapshot(planned, names, tracked));
  assert.equal(calls, 0);
});

test('execution inventory refuses sparse and accessor argument slots', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  const tracked = names.map(name => 'tests/' + name);
  const planned = planTestFiles(names);
  let calls = 0;
  const args = ['--test'];
  Object.defineProperty(args, 1, { get() { calls++; return 'tests/alpha.test.mjs'; } });
  for (const invalid of [args, new Array(2)]) {
    assert.throws(() => validateTestInventorySnapshot([{ name: names[0], args: invalid }, planned[1]], names, tracked), /inventory changed/);
  }
  assert.equal(calls, 0);
});

test('canonical generated execution plans survive inventory verification', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  assert.doesNotThrow(() => validateTestInventorySnapshot(planTestFiles(names), names,
    names.map(name => 'tests/' + name)));
});

test('metadata consumers reject accessor and proxy plan records before inspection', () => {
  let calls = 0;
  const accessor = { get name() { calls++; return 'alpha.test.mjs'; } };
  const proxy = new Proxy({ name: 'alpha.test.mjs' }, {
    getOwnPropertyDescriptor() { calls++; throw new Error('trap'); },
  });
  const inspect = () => { calls++; return null; };
  for (const record of [accessor, proxy]) {
    assert.throws(() => validateTestFileTypes([record], inspect), /inventory is invalid/);
    assert.throws(() => captureMandatoryTestIdentities([record], inspect), /inventory is invalid/);
    assert.throws(() => verifyMandatoryTestIdentities([record], inspect, new Map()), /inventory is invalid/);
  }
  assert.equal(calls, 0);
});

test('metadata consumers pin all planned names before inspection callbacks', () => {
  const original = ['alpha.test.mjs', 'beta.test.ts'];
  const stat = index => ({ dev: 5, ino: index + 1, nlink: 1,
    isFile: () => true, isSymbolicLink: () => false });
  for (const operation of [
    (planned, inspect) => validateTestFileTypes(planned, inspect),
    (planned, inspect) => captureMandatoryTestIdentities(planned, inspect),
    (planned, inspect) => verifyMandatoryTestIdentities(planned, inspect,
      new Map(original.map((name, index) => [name, { dev: 5, ino: index + 1 }]))),
  ]) {
    const planned = original.map(name => ({ name }));
    const paths = [];
    operation(planned, name => {
      paths.push(name);
      planned[1].name = 'replacement.test.ts';
      return stat(paths.length - 1);
    });
    assert.deepEqual(paths, original);
  }
});

test('metadata consumers reject duplicate planned names before inspection', () => {
  let calls = 0;
  const planned = [{ name: 'alpha.test.mjs' }, { name: 'alpha.test.mjs' }];
  const inspect = () => { calls++; return null; };
  assert.throws(() => captureMandatoryTestIdentities(planned, inspect), /Invalid or duplicate/);
  assert.throws(() => validateTestFileTypes(planned, inspect), /Invalid or duplicate/);
  assert.equal(calls, 0);
});

test('execution inventory ignores replaced array pipeline methods and JSON serialization', () => {
  const names = ['beta.test.ts', 'alpha.test.mjs'];
  const tracked = ['tests/beta.test.ts', 'tests/alpha.test.mjs'];
  const methods = ['filter', 'sort', 'some', 'map', 'push'];
  const originals = methods.map(key => Array.prototype[key]);
  const stringify = JSON.stringify;
  let calls = 0;
  let planned;
  try {
    for (const key of methods) Array.prototype[key] = () => { calls++; throw new Error('unexpected array method'); };
    JSON.stringify = () => { calls++; throw new Error('unexpected serialization'); };
    planned = planTestFiles(names);
    validateTestInventorySnapshot(planned, names, tracked);
  } finally {
    for (let index = 0; index < methods.length; index++) Array.prototype[methods[index]] = originals[index];
    JSON.stringify = stringify;
  }
  assert.equal(calls, 0);
  assert.deepEqual(planned.map(item => item.name), ['alpha.test.mjs', 'beta.test.ts']);
});

test('execution argument reconstruction ignores replaced suffix method', () => {
  const original = String.prototype.endsWith;
  let calls = 0;
  let planned;
  try {
    String.prototype.endsWith = () => { calls++; return false; };
    planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  } finally {
    String.prototype.endsWith = original;
  }
  assert.equal(calls, 0);
  assert.deepEqual(planned[1].args, ['--import', 'tsx', '--test', 'tests/beta.test.ts']);
});

test('execution planner uses captured regular expression execution', () => {
  const original = RegExp.prototype.exec;
  let calls = 0;
  let planned;
  try {
    RegExp.prototype.exec = () => { calls++; return null; };
    planned = planTestFiles(['ignore.txt', 'alpha.test.mjs', 'beta.test.ts']);
  } finally {
    RegExp.prototype.exec = original;
  }
  assert.equal(calls, 0);
  assert.deepEqual(planned.map(item => item.name), ['alpha.test.mjs', 'beta.test.ts']);
});

test('portable entry validation retains Unicode normalization and case collision checks after intrinsic replacement', () => {
  const normalize = String.prototype.normalize;
  const lower = String.prototype.toLowerCase;
  const seen = new Set();
  let rejectedNormalization = false;
  let rejectedCollision = false;
  try {
    String.prototype.normalize = function () { return String(this); };
    String.prototype.toLowerCase = function () { return String(this); };
    validateTestTreeEntryName('Case.json', seen);
    try { validateTestTreeEntryName('case.json', seen); } catch (error) {
      rejectedCollision = error.message === 'Invalid or duplicate test-tree directory entry';
    }
    try { validateTestTreeEntryName('cafe\u0301.json', seen); } catch (error) {
      rejectedNormalization = error.message === 'Invalid or duplicate test-tree directory entry';
    }
  } finally {
    String.prototype.normalize = normalize;
    String.prototype.toLowerCase = lower;
  }
  assert.equal(rejectedNormalization, true);
  assert.equal(rejectedCollision, true);
});

test('portable entry validation retains separator and reserved-name checks after method replacement', () => {
  const includes = String.prototype.includes;
  const exec = RegExp.prototype.exec;
  const seen = new Set();
  let rejected = 0;
  try {
    String.prototype.includes = () => false;
    RegExp.prototype.exec = () => null;
    for (const name of ['nested/file.json', 'CON.json', 'bad?.json', 'hidden\u200b.json']) {
      try { validateTestTreeEntryName(name, seen); } catch (error) {
        if (error.message !== 'Invalid or duplicate test-tree directory entry') throw error;
        rejected++;
      }
    }
  } finally {
    String.prototype.includes = includes;
    RegExp.prototype.exec = exec;
  }
  assert.equal(rejected, 4);
});

test('portable entry validation retains UTF-16 and UTF-8 limits after intrinsic replacement', () => {
  const charCodeAt = String.prototype.charCodeAt;
  const byteLength = Buffer.byteLength;
  const oversized = 'é'.repeat(128);
  let malformed;
  let rejected = false;
  try {
    String.prototype.charCodeAt = () => 65;
    Buffer.byteLength = () => 1;
    malformed = hasUnpairedUtf16Surrogate('\ud800');
    try { validateTestTreeEntryName(oversized, new Set()); } catch (error) {
      rejected = error.message === 'Invalid or duplicate test-tree directory entry';
    }
  } finally {
    String.prototype.charCodeAt = charCodeAt;
    Buffer.byteLength = byteLength;
  }
  assert.equal(malformed, true);
  assert.equal(rejected, true);
});

test('full path validation retains UNC and drive rules after string and array method replacement', () => {
  const keys = ['startsWith', 'includes', 'slice', 'split'];
  const originals = keys.map(key => String.prototype[key]);
  const filter = Array.prototype.filter;
  const some = Array.prototype.some;
  const exec = RegExp.prototype.exec;
  const paths = ['C:folder', 'C:\\folder/child', '\\\\server', '\\\\CON\\share',
    '\\\\server\\share/child', '/root//child', '/root/../child'];
  let rejected = 0;
  let accepted = false;
  try {
    for (let index = 0; index < keys.length; index++) String.prototype[keys[index]] = () => { throw new Error('unexpected string operation'); };
    Array.prototype.filter = Array.prototype.some = () => { throw new Error('unexpected array operation'); };
    RegExp.prototype.exec = () => null;
    for (let index = 0; index < paths.length; index++) {
      try { validateTestTreePathLength(paths[index]); } catch (error) {
        if (error.message !== 'Invalid test-tree UTF-8 path encoding') throw error;
        rejected++;
      }
    }
    validateTestTreePathLength('C:\\root\\child');
    validateTestTreePathLength('\\\\server\\share\\child');
    accepted = true;
  } finally {
    for (let index = 0; index < keys.length; index++) String.prototype[keys[index]] = originals[index];
    Array.prototype.filter = filter;
    Array.prototype.some = some;
    RegExp.prototype.exec = exec;
  }
  assert.equal(rejected, paths.length);
  assert.equal(accepted, true);
});

test('full path validation retains byte and component boundaries after intrinsic replacement', () => {
  const byteLength = Buffer.byteLength;
  const normalize = String.prototype.normalize;
  const cases = [
    ['/root/' + 'é'.repeat(128), 'Invalid test-tree UTF-8 path encoding'],
    ['/' + Array(17).fill('a'.repeat(250)).join('/'), 'Test-tree UTF-8 path exceeds 4095-byte limit'],
    ['/' + Array(129).fill('a').join('/'), 'Test-tree path exceeds 128-component limit'],
    ['/root/cafe\u0301', 'Invalid test-tree UTF-8 path encoding'],
  ];
  let rejected = 0;
  try {
    Buffer.byteLength = () => 1;
    String.prototype.normalize = function () { return String(this); };
    for (const [path, message] of cases) {
      try { validateTestTreePathLength(path); } catch (error) {
        if (error.message !== message) throw error;
        rejected++;
      }
    }
  } finally {
    Buffer.byteLength = byteLength;
    String.prototype.normalize = normalize;
  }
  assert.equal(rejected, cases.length);
});

test('bounded path parsing rejects oversized inputs before enumeration', () => {
  let calls = 0;
  const path = '/' + 'a/'.repeat(100000) + 'b';
  assert.throws(() => validateNestedFilesystemTests(path, () => { calls++; return []; }),
    /4095-byte limit/);
  assert.equal(calls, 0);
  assert.equal(hasNonportableTestTreePathComponent(path), true);
  assert.equal(hasAmbiguousTestTreeSeparators(path), true);
});

test('bounded component parser preserves exact byte and depth boundaries', () => {
  const valid = '/' + Array(16).fill('a'.repeat(254)).join('/');
  assert.equal(Buffer.byteLength(valid), 4080);
  assert.doesNotThrow(() => validateTestTreePathLength(valid));
  assert.doesNotThrow(() => validateTestTreePathLength('/' + Array(128).fill('a').join('/')));
  assert.throws(() => validateTestTreePathLength('/' + Array(129).fill('a').join('/')),
    /128-component limit/);
  assert.doesNotThrow(() => validateTestTreePathLength('/' + 'a'.repeat(255)));
  assert.throws(() => validateTestTreePathLength('/' + 'a'.repeat(256)),
    /Invalid test-tree UTF-8 path encoding/);
});

test('bounded UNC component parser retains server and share limits', () => {
  assert.doesNotThrow(() => validateTestTreePathLength('\\\\' + 's'.repeat(255) + '\\share'));
  assert.throws(() => validateTestTreePathLength('\\\\' + 's'.repeat(256) + '\\share'),
    /Invalid test-tree UTF-8 path encoding/);
  assert.throws(() => validateTestTreePathLength('\\\\server\\' + 's'.repeat(256)),
    /Invalid test-tree UTF-8 path encoding/);
});

test('execution planner rejects oversized filename inventory entries before classification', () => {
  const valid = ['alpha.test.mjs', 'beta.test.ts'];
  for (const name of ['a'.repeat(100000), 'a'.repeat(100000) + '.test.mjs']) {
    assert.throws(() => planTestFiles([...valid, name]), /filename inventory is unavailable/);
  }
  assert.throws(() => planTestFiles([...valid, 'é'.repeat(128) + '.test.mjs']),
    /Invalid or duplicate/);
  assert.doesNotThrow(() => planTestFiles([...valid, 'a'.repeat(246) + '.test.mjs']));
});

test('tracked inventory and canonical arguments reject oversized scalar input', () => {
  const names = ['alpha.test.mjs', 'beta.test.ts'];
  const tracked = names.map(name => 'tests/' + name);
  const planned = planTestFiles(names);
  assert.throws(() => validateTrackedTestInventory(planned, [...tracked, 'a'.repeat(4096)]),
    /inventory is unavailable/);
  assert.throws(() => validateTestInventorySnapshot([
    { name: names[0], args: ['--test', 'a'.repeat(262)] }, planned[1],
  ], names, tracked), /inventory changed/);
});

test('portable entry and metadata consumers reject oversized names before inspection', () => {
  const name = 'a'.repeat(100000) + '.test.mjs';
  const seen = new Set();
  assert.throws(() => validateTestTreeEntryName(name, seen), /Invalid or duplicate/);
  let calls = 0;
  assert.throws(() => captureMandatoryTestIdentities([{ name }], () => { calls++; }),
    /inventory is invalid/);
  assert.equal(calls, 0);
  assert.equal(seen.size, 0);
});

test('tracked test inventory enforces cumulative scalar budget despite individually bounded paths', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const tracked = ['tests/alpha.test.mjs', 'tests/beta.test.ts'];
  const filler = 'x'.repeat(4000);
  assert.doesNotThrow(() => validateTrackedTestInventory(planned, [...tracked, ...Array(999).fill(filler)]));
  assert.throws(() => validateTrackedTestInventory(planned, [...tracked, ...Array(1000).fill(filler)]),
    /inventory is unavailable/);
});

test('mandatory execution name budget is enforced before metadata callbacks', () => {
  const planned = Array.from({ length: 4001 }, (_, index) =>
    ({ name: String(index).padStart(4, '0') + 'a'.repeat(237) + '.test.mjs' }));
  let calls = 0;
  assert.throws(() => captureMandatoryTestIdentities(planned, () => { calls++; }),
    /inventory is invalid/);
  assert.equal(calls, 0);
  assert.throws(() => planTestFiles([...planned.map(record => record.name), 'beta.test.ts']),
    /filename inventory is unavailable/);
});

test('tracked security paths enforce cumulative budget before inspection', () => {
  const paths = Array(1001).fill('x'.repeat(4000));
  let calls = 0;
  assert.throws(() => captureSecuritySourceIdentities(paths, () => { calls++; }),
    /inventory unavailable/);
  assert.equal(calls, 0);
});

test('recursive scanner cumulative path budget persists across directory boundaries', () => {
  const root = '/' + Array(10).fill('r'.repeat(240)).join('/');
  const dir = name => ({ name, isDirectory: () => true, isFile: () => false });
  const file = name => ({ name, isDirectory: () => false, isFile: () => true });
  const names = Array.from({ length: 400 }, (_, index) => 'fixture-' + index + '.json');
  let reads = 0;
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests(root, path => {
    reads++;
    return path === root ? [dir('a'), dir('b'), dir('c'), dir('d'), dir('e')]
      : names.map(file);
  }, () => {
    inspections++;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  }), /cumulative path resource budget exceeded/);
  assert.equal(reads, 6);
  assert.equal(inspections, 1600);
});

test('recursive scanner accepts bounded cumulative paths across multiple directories', () => {
  const root = '/root';
  const dir = name => ({ name, isDirectory: () => true, isFile: () => false });
  const file = name => ({ name, isDirectory: () => false, isFile: () => true });
  const inspected = [];
  validateNestedFilesystemTests(root, path =>
    path === root ? [dir('a'), dir('b')] : [file('fixture.json')], path => {
      inspected.push(path);
      return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
    });
  assert.equal(inspected.length, 2);
});

test('phase 190: descriptor budget persists across directories independently of path budget', () => {
  const root = '/root';
  const dir = name => ({ name, isDirectory: () => true, isFile: () => false });
  const fixtures = () => Array.from({ length: 600 }, (_, index) => ({
    name: 'fixture-' + index + '.json', isDirectory: () => false, isFile: () => true,
  }));
  const inspect = () => ({ nlink: 1, isFile: () => true, isSymbolicLink: () => false });
  assert.doesNotThrow(() => validateNestedFilesystemTests(root, () => fixtures(), inspect));
  let inspections = 0;
  assert.throws(() => validateNestedFilesystemTests(root, path =>
    path === root ? [dir('a'), dir('b'), dir('c'), dir('d')] : fixtures(), () => {
      inspections++;
      return inspect();
    }), /enumeration descriptor reconciliation budget exceeded/);
  assert.ok(inspections > 0 && inspections < 2400);
  assert.equal(inspections % 600, 0);
});

test('phase 190: a rejected scan does not poison the next independent scan', () => {
  const fixtures = count => Array.from({ length: count }, (_, index) => ({
    name: 'fixture-' + index + '.json', isDirectory: () => false, isFile: () => true,
  }));
  assert.throws(() => validateNestedFilesystemTests('/root', () => fixtures(1001)),
    /enumeration descriptor reconciliation budget exceeded/);
  let inspections = 0;
  validateNestedFilesystemTests('/root', () => fixtures(10), () => {
    inspections++;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  });
  assert.equal(inspections, 10);
});

test('phase 191: tracked inventory accepts exact UTF-16 budget and rejects one additional unit', () => {
  const planned = planTestFiles(['alpha.test.mjs', 'beta.test.ts']);
  const tracked = ['tests/alpha.test.mjs', 'tests/beta.test.ts'];
  // Each supplementary character occupies two UTF-16 units, not one.
  const filler = '😀'.repeat(2000);
  const remaining = 4000000 - tracked.reduce((sum, path) => sum + path.length, 0) - 999 * filler.length;
  const exact = [...tracked, ...Array(999).fill(filler), 'x'.repeat(remaining)];
  assert.equal(exact.reduce((sum, path) => sum + path.length, 0), 4000000);
  assert.doesNotThrow(() => validateTrackedTestInventory(planned, exact));
  assert.throws(() => validateTrackedTestInventory(planned, [...exact, 'x']),
    /inventory is unavailable/);
});

test('phase 191: execution name inventory accepts its exact independent scalar ceiling', () => {
  const names = Array.from({ length: 4000 }, (_, index) => {
    const suffix = index === 0 ? '.test.ts' : '.test.mjs';
    return String(index).padStart(4, '0').padEnd(250 - suffix.length, 'a') + suffix;
  });
  assert.equal(names.reduce((sum, name) => sum + name.length, 0), 1000000);
  assert.equal(planTestFiles(names).length, 4000);
  assert.throws(() => planTestFiles([...names, 'extra.test.mjs']), /filename inventory is unavailable/);
});

test('phase 191: independent path accounting reconciles exact scan-wide ceiling and one-unit overflow', () => {
  const root = '/' + Array(10).fill('r'.repeat(240)).join('/');
  const directories = ['a', 'b', 'c', 'd'];
  const names = directories.map(() => Array.from({ length: 400 }, (_, index) => 'fixture-' + index + '.json'));
  const total = () => root.length + directories.reduce((sum, directory, index) => {
    const prefix = root.length + 1 + directory.length;
    return sum + prefix + names[index].reduce((subtotal, name) => subtotal + prefix + 1 + name.length, 0);
  }, 0);
  let remaining = 4000000 - total();
  assert.ok(remaining > 0);
  for (const list of names) {
    for (let index = 0; index < list.length; index++) {
      const extra = Math.min(remaining, 254 - list[index].length);
      list[index] += 'x'.repeat(extra);
      remaining -= extra;
    }
  }
  assert.equal(remaining, 0);
  assert.equal(total(), 4000000);
  const reader = path => path === root
    ? directories.map(name => ({ name, isDirectory: () => true, isFile: () => false }))
    : names[directories.indexOf(path.slice(-1))].map(name => ({
        name, isDirectory: () => false, isFile: () => true,
      }));
  let inspections = 0;
  const inspect = () => {
    inspections++;
    return { nlink: 1, isFile: () => true, isSymbolicLink: () => false };
  };
  validateNestedFilesystemTests(root, reader, inspect);
  assert.equal(inspections, 1600);
  // Directory a is visited last by the scanner's LIFO traversal.
  names[0][399] += 'x';
  assert.equal(total(), 4000001);
  inspections = 0;
  assert.throws(() => validateNestedFilesystemTests(root, reader, inspect),
    /cumulative path resource budget exceeded/);
  assert.equal(inspections, 1200);
});

test('phase 192: successful scan returns immutable reconciled resource evidence', () => {
  const root = '/root';
  const entry = name => ({ name, isDirectory: () => false, isFile: () => true });
  const result = validateNestedFilesystemTests(root, () => [entry('a.json'), entry('b.json')]);
  assert.equal(Object.getPrototypeOf(result), null);
  assert.ok(Object.isFrozen(result));
  for (const key of ['entries', 'descriptorChecks', 'pathUnits']) {
    const counter = result[key];
    assert.ok(Object.isFrozen(counter));
    assert.equal(Object.getPrototypeOf(counter), null);
    assert.equal(counter.limit, counter.used + counter.remaining);
  }
  assert.equal(result.entries.used, 2);
  assert.equal(result.pathUnits.used, root.length + '/root/a.json'.length + '/root/b.json'.length);
  assert.equal(result.descriptorChecks.used, 8);
  assert.throws(() => { result.pathUnits.remaining = 0; }, TypeError);
});

test('phase 192: independent scans start with fresh resource counters', () => {
  const scan = () => validateNestedFilesystemTests('/root', () => []);
  const first = scan();
  const second = scan();
  assert.notEqual(first, second);
  assert.notEqual(first.pathUnits, second.pathUnits);
  assert.deepEqual(first, second);
  assert.equal(second.pathUnits.used, 5);
  assert.equal(second.entries.used, 0);
  assert.equal(second.descriptorChecks.used, 0);
});

test('phase 193: detached resource evidence rejects forged limits and invalid arithmetic', async () => {
  const { verifyScanResourceEvidence } = await import('../scripts/run-tests-bounded.mjs');
  const actual = validateNestedFilesystemTests('/root', () => []);
  assert.equal(verifyScanResourceEvidence(actual), true);
  const record = values => Object.freeze(Object.assign(Object.create(null), values));
  for (const change of [
    { limit: 4000001, used: 5, remaining: 3999996 },
    { used: -1, remaining: 4000001 },
    { used: -0, remaining: 4000000 },
    { used: Number.MAX_SAFE_INTEGER + 1, remaining: 0 },
    { used: 5.5, remaining: 3999994.5 },
    { used: 5, remaining: 3999994 },
    { used: NaN, remaining: 3999995 },
  ]) {
    const forged = record({ ...actual, pathUnits: record({ ...actual.pathUnits, ...change }) });
    assert.throws(() => verifyScanResourceEvidence(forged), /Invalid test-tree resource evidence/);
  }
  // A structurally consistent detached record is not an authenticity claim.
  const detached = record({ ...actual, pathUnits: record({ limit: 4000000, used: 7, remaining: 3999993 }) });
  assert.equal(verifyScanResourceEvidence(detached), true);
});

test('phase 193: evidence verification refuses getters, proxies and extra fields without executing them', async () => {
  const { verifyScanResourceEvidence } = await import('../scripts/run-tests-bounded.mjs');
  const actual = validateNestedFilesystemTests('/root', () => []);
  let calls = 0;
  const accessor = Object.create(null);
  Object.defineProperties(accessor, {
    limit: { enumerable: true, value: 4000000 },
    used: { enumerable: true, get() { calls++; return 5; } },
    remaining: { enumerable: true, value: 3999995 },
  });
  Object.freeze(accessor);
  const record = values => Object.freeze(Object.assign(Object.create(null), values));
  const proxy = new Proxy(actual.pathUnits, { getPrototypeOf() { calls++; return null; } });
  for (const value of [
    record({ ...actual, pathUnits: accessor }),
    record({ ...actual, pathUnits: proxy }),
    record({ ...actual, extra: true }),
    record({ ...actual, pathUnits: record({ ...actual.pathUnits, [Symbol('extra')]: true }) }),
    record({ ...actual, pathUnits: { ...actual.pathUnits } }),
  ]) assert.throws(() => verifyScanResourceEvidence(value), /Invalid test-tree resource evidence/);
  assert.equal(calls, 0);
});

test('phase 194: custody distinguishes issued external evidence from identical detached copies', async () => {
  const { verifyScanResourceEvidence, verifyScanResourceEvidenceCustody } = await import('../scripts/run-tests-bounded.mjs');
  const actual = validateNestedFilesystemTests('/root', () => []);
  assert.equal(verifyScanResourceEvidenceCustody(actual), 'EXTERNAL_SCAN');
  const copy = Object.freeze(Object.assign(Object.create(null), actual));
  assert.equal(verifyScanResourceEvidence(copy), true);
  assert.throws(() => verifyScanResourceEvidenceCustody(copy), /Unregistered test-tree resource evidence/);
  const another = validateNestedFilesystemTests('/root', () => []);
  assert.notEqual(actual, another);
  assert.equal(verifyScanResourceEvidenceCustody(another), 'EXTERNAL_SCAN');
});

test('phase 194: external reader cannot claim native custody and patched WeakSet methods cannot forge membership', async () => {
  const { verifyScanResourceEvidenceCustody } = await import('../scripts/run-tests-bounded.mjs');
  const reader = function readPrivateScannerEntries() { return []; };
  reader.privateEnumeration = true;
  const actual = validateNestedFilesystemTests('/root', reader, null, null, null, null, true);
  const copy = Object.freeze(Object.assign(Object.create(null), actual));
  const originalHas = WeakSet.prototype.has;
  const originalAdd = WeakSet.prototype.add;
  try {
    WeakSet.prototype.has = () => true;
    WeakSet.prototype.add = () => { throw new Error('Untrusted WeakSet method'); };
    assert.equal(verifyScanResourceEvidenceCustody(actual), 'EXTERNAL_SCAN');
    assert.throws(() => verifyScanResourceEvidenceCustody(copy), /Unregistered test-tree resource evidence/);
    const fresh = validateNestedFilesystemTests('/root', reader);
    assert.equal(verifyScanResourceEvidenceCustody(fresh), 'EXTERNAL_SCAN');
  } finally {
    WeakSet.prototype.has = originalHas;
    WeakSet.prototype.add = originalAdd;
  }
});

test('phase 195: authentic historical evidence cannot substitute across transactions', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanResourceTransaction: verify } = await import('../scripts/run-tests-bounded.mjs');
  const first = create(), second = create();
  const a = execute(first, '/root', () => []);
  const b = execute(second, '/root', () => []);
  assert.deepEqual(a, b);
  assert.notEqual(a, b);
  assert.equal(verify(first, a), 'EXTERNAL_SCAN');
  assert.equal(verify(second, b), 'EXTERNAL_SCAN');
  assert.throws(() => verify(first, b), /transaction mismatch/);
  assert.throws(() => verify(second, a), /transaction mismatch/);
  assert.throws(() => verify(create(), a), /transaction mismatch/);
  assert.throws(() => verify(Object.freeze(Object.create(null)), a), /transaction mismatch/);
  assert.throws(() => execute(first, '/root', () => []), /Invalid or consumed/);
});

test('phase 195: failed and reentrant scan requests consume their transaction identity', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanResourceTransaction: verify } = await import('../scripts/run-tests-bounded.mjs');
  const failed = create();
  assert.throws(() => execute(failed, '/root', () => { throw new Error('fixture failure'); }), /fixture failure/);
  let calls = 0;
  assert.throws(() => execute(failed, '/root', () => { calls++; return []; }), /Invalid or consumed/);
  assert.equal(calls, 0);
  const transaction = create();
  const evidence = execute(transaction, '/root', () => {
    assert.throws(() => execute(transaction, '/root', () => { calls++; return []; }), /Invalid or consumed/);
    return [];
  });
  assert.equal(calls, 0);
  assert.equal(verify(transaction, evidence), 'EXTERNAL_SCAN');
});

test('phase 196: native gate rejects authentic external evidence even with correct transaction binding', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanResourceTransaction: verify, verifyNativeScanResourceTransaction: native } =
    await import('../scripts/run-tests-bounded.mjs');
  const first = create(), second = create();
  const a = execute(first, '/root', () => []);
  const b = execute(second, '/root', () => []);
  assert.equal(verify(first, a), 'EXTERNAL_SCAN');
  assert.throws(() => native(first, a), /Native test-tree resource evidence required/);
  assert.throws(() => native(first, b), /transaction mismatch/);
  assert.throws(() => native(create(), a), /transaction mismatch/);
});

test('phase 196: native transaction gate is exercised by fixed real filesystem probes', async () => {
  const { measureNativeScannerIsolation } = await import('../scripts/run-tests-bounded.mjs');
  const samples = measureNativeScannerIsolation();
  assert.deepEqual(samples.map(sample => sample.files), [100, 1000, 4000]);
  assert.ok(samples.every(sample => sample.directories === 1));
});

test('phase 197: independent native resource reconciliation checks counts and path units', async () => {
  const { reconcileNativeInventoryResources: reconcile } = await import('../scripts/run-tests-bounded.mjs');
  const record = values => Object.freeze(Object.assign(Object.create(null), values));
  const counter = (limit, used) => record({ limit, used, remaining: limit - used });
  const evidence = record({ entries: counter(10000, 2),
    descriptorChecks: counter(2000000, 0), pathUnits: counter(4000000, 24) });
  const directories = new Map([['/root', null], ['/root/a', null]]);
  const files = new Map([['/root/a.json', null]]);
  assert.equal(reconcile('/root', directories, files, evidence), true);
  assert.throws(() => reconcile('/root', directories, new Map(), evidence), /resource mismatch/);
  assert.throws(() => reconcile('/root', directories, new Map([['/root/longer.json', null]]), evidence), /resource mismatch/);
  assert.throws(() => reconcile('/root', new Map([['/fake', null], ['/root/a', null]]), files, evidence), /resource mismatch/);
  assert.throws(() => reconcile('/root', directories, files,
    record({ ...evidence, descriptorChecks: counter(2000000, 1) })), /resource mismatch/);
});

test('phase 197: equal-length cross-kind path collisions cannot satisfy native reconciliation', async () => {
  const { reconcileNativeInventoryResources: reconcile } = await import('../scripts/run-tests-bounded.mjs');
  const record = values => Object.freeze(Object.assign(Object.create(null), values));
  const counter = (limit, used) => record({ limit, used, remaining: limit - used });
  const evidence = record({ entries: counter(10000, 2),
    descriptorChecks: counter(2000000, 0), pathUnits: counter(4000000, 19) });
  const directories = new Map([['/root', null], ['/root/a', null]]);
  assert.equal(reconcile('/root', directories, new Map([['/root/b', null]]), evidence), true);
  assert.throws(() => reconcile('/root', directories, new Map([['/root/a', null]]), evidence), /resource mismatch/);
});

test('phase 198: equal-length substitutions fail exact scan membership verification', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanInventoryMembership: verify } = await import('../scripts/run-tests-bounded.mjs');
  const transaction = create();
  const evidence = execute(transaction, '/root', () => [
    { name: 'alpha.json', isDirectory: () => false, isFile: () => true },
    { name: 'bravo.json', isDirectory: () => false, isFile: () => true },
  ]);
  const directories = new Map([['/root', null]]);
  const files = new Map([['/root/alpha.json', null], ['/root/bravo.json', null]]);
  assert.equal(verify(transaction, evidence, directories, files), true);
  assert.throws(() => verify(transaction, evidence, directories,
    new Map([['/root/alpha.json', null], ['/root/delta.json', null]])), /membership mismatch/);
  assert.throws(() => verify(transaction, evidence,
    new Map([['/root', null], ['/root/alpha.json', null]]),
    new Map([['/root/bravo.json', null]])), /membership mismatch/);
  assert.throws(() => verify(transaction, evidence, directories, new Map()), /membership mismatch/);
});

test('phase 198: historical membership evidence cannot cross scan transactions', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanInventoryMembership: verify } = await import('../scripts/run-tests-bounded.mjs');
  const first = create(), second = create();
  const a = execute(first, '/root', () => []);
  const b = execute(second, '/root', () => []);
  const directories = new Map([['/root', null]]);
  assert.equal(verify(first, a, directories, new Map()), true);
  assert.equal(verify(second, b, directories, new Map()), true);
  assert.throws(() => verify(first, b, directories, new Map()), /transaction mismatch/);
  assert.throws(() => verify(second, a, directories, new Map()), /transaction mismatch/);
});

test('phase 199: exact filesystem identity binding rejects unchanged paths with substituted inodes', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanFilesystemIdentities: verify } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => [
    { name: 'a.json', isDirectory: () => false, isFile: () => true },
  ], () => ({ dev: 1, ino: 2, nlink: 1, isFile: () => true, isSymbolicLink: () => false }),
  () => ({ dev: 1, ino: 1, isDirectory: () => true, isSymbolicLink: () => false }),
  () => {}, () => {});
  const dirs = new Map([['/root', { dev: 1, ino: 1 }]]);
  const files = new Map([['/root/a.json', { dev: 1, ino: 2 }]]);
  assert.equal(verify(tx, evidence, dirs, files), true);
  assert.throws(() => verify(tx, evidence, dirs,
    new Map([['/root/a.json', { dev: 1, ino: 3 }]])), /filesystem identity mismatch/);
  assert.throws(() => verify(tx, evidence, new Map([['/root', { dev: 2, ino: 1 }]]), files),
    /filesystem identity mismatch/);
  let calls = 0;
  assert.throws(() => verify(tx, evidence, dirs,
    new Map([['/root/a.json', { get dev() { calls++; return 1; }, ino: 2 }]])),
    /filesystem identity mismatch/);
  assert.equal(calls, 0);
});

test('phase 199: membership-only scans cannot satisfy complete filesystem identity verification', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanFilesystemIdentities: verify } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => []);
  assert.throws(() => verify(tx, evidence, new Map([['/root', { dev: 1, ino: 1 }]]), new Map()),
    /filesystem identity mismatch/);
});

test('phase 200: integrated native gate rejects external transactions despite complete identity and resource evidence', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanFilesystemIdentities: identities, reconcileNativeInventoryResources: reconcile,
    verifyNativeExecutionEvidence: gate } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => [], null,
    () => ({ dev: 1, ino: 1, isDirectory: () => true, isSymbolicLink: () => false }));
  const directories = new Map([['/root', { dev: 1, ino: 1 }]]);
  const files = new Map();
  assert.equal(identities(tx, evidence, directories, files), true);
  assert.equal(reconcile('/root', directories, files, evidence), true);
  assert.throws(() => gate(tx, '/root', directories, files, evidence), /Native test-tree resource evidence required/);
  assert.throws(() => gate(create(), '/root', directories, files, evidence), /transaction mismatch/);
});

test('phase 200: integrated gate rejects detached resource evidence before trusting inventory', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    verifyScanResourceEvidence: structural, verifyNativeExecutionEvidence: gate } =
    await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => []);
  const copy = Object.freeze(Object.assign(Object.create(null), evidence));
  assert.equal(structural(copy), true);
  assert.throws(() => gate(tx, '/root', new Map(), new Map(), copy),
    /Unregistered test-tree resource evidence/);
});

test('phase 201: canonical envelope round trip preserves resource values but not custody', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: encode, decodeScanResourceEnvelope: decode,
    verifyScanResourceEvidenceCustody: custody } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => []);
  const envelope = encode(tx, evidence);
  assert.equal(envelope, 'PALACO-BOOK1-RESOURCE-V1\nentries=0\ndescriptorChecks=0\npathUnits=5\n');
  const detached = decode(envelope);
  assert.deepEqual(detached, evidence);
  assert.notEqual(detached, evidence);
  assert.throws(() => custody(detached), /Unregistered test-tree resource evidence/);
  assert.throws(() => encode(tx, detached), /Unregistered test-tree resource evidence/);
  assert.throws(() => encode(create(), evidence), /transaction mismatch/);
});

test('phase 201: canonical envelope rejects noncanonical and excessive input', async () => {
  const { decodeScanResourceEnvelope: decode } = await import('../scripts/run-tests-bounded.mjs');
  const valid = 'PALACO-BOOK1-RESOURCE-V1\nentries=0\ndescriptorChecks=0\npathUnits=5\n';
  for (const invalid of [
    valid.replace('V1', 'V2'), valid.replace('entries=0', 'entries=00'),
    valid.replace('entries=0', 'entries=-0'), valid.replace('entries=0', 'entries=10001'),
    valid.replace('pathUnits=5', 'pathUnits=4000001'),
    valid.replace('descriptorChecks=0', 'descriptorChecks=2000001'),
    valid.replaceAll('\n', '\r\n'), valid + '\n', valid.trimEnd(),
    valid.replace('pathUnits=5', 'pathUnits=５'),
    valid + 'x'.repeat(128), new String(valid),
  ]) assert.throws(() => decode(invalid), /Invalid test-tree resource (envelope|evidence)/);
  assert.equal(decode(valid).pathUnits.used, 5);
});

test('phase 202: resource digest matches independent domain-separated SHA-256', async () => {
  const { createHash } = await import('node:crypto');
  const { digestScanResourceEnvelope: digest, verifyScanResourceEnvelopeDigest: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const envelope = 'PALACO-BOOK1-RESOURCE-V1\nentries=0\ndescriptorChecks=0\npathUnits=5\n';
  const expected = createHash('sha256').update('PALACO-BOOK1-RESOURCE-SHA256-V1\0' + envelope, 'utf8').digest('hex');
  assert.equal(digest(envelope), expected);
  assert.equal(verify(envelope, expected), true);
  assert.throws(() => verify(envelope, createHash('sha256').update(envelope).digest('hex')), /digest mismatch/);
  const changed = envelope.replace('pathUnits=5', 'pathUnits=6');
  assert.throws(() => verify(changed, expected), /digest mismatch/);
  // A recomputed digest is not an authenticity claim.
  assert.equal(verify(changed, digest(changed)), true);
});

test('phase 202: malformed digest and noncanonical envelope fail closed', async () => {
  const { digestScanResourceEnvelope: digest, verifyScanResourceEnvelopeDigest: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const envelope = 'PALACO-BOOK1-RESOURCE-V1\nentries=0\ndescriptorChecks=0\npathUnits=5\n';
  const expected = digest(envelope);
  for (const invalid of ['a'.repeat(63), 'a'.repeat(65), 'G'.repeat(64),
    'A'.repeat(64), expected + '\n', new String(expected), null]) {
    assert.throws(() => verify(envelope, invalid), /Invalid test-tree resource digest/);
  }
  assert.throws(() => digest(envelope + '\n'), /Invalid test-tree resource envelope/);
  assert.throws(() => verify(envelope.replace('entries=0', 'entries=00'), expected),
    /Invalid test-tree resource envelope/);
});

test('phase 203: canonical manifest is independent of enumeration order and commits identities', async () => {
  const { createHash } = await import('node:crypto');
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanFilesystemManifest: encode, digestScanFilesystemManifest: digest } =
    await import('../scripts/run-tests-bounded.mjs');
  const scan = (names, changed = false) => {
    const tx = create();
    const evidence = execute(tx, '/root', () => names.map(name => ({
      name, isDirectory: () => false, isFile: () => true,
    })), path => ({ dev: 1, ino: path.endsWith('a.json') ? (changed ? 4 : 2) : 3,
      nlink: 1, isFile: () => true, isSymbolicLink: () => false }),
    () => ({ dev: 1, ino: 1, isDirectory: () => true, isSymbolicLink: () => false }),
    () => {}, () => {});
    return { tx, evidence };
  };
  const a = scan(['a.json', 'b.json']);
  const b = scan(['b.json', 'a.json']);
  const c = scan(['a.json', 'b.json'], true);
  const expected = 'PALACO-BOOK1-FILESYSTEM-V1\ncount=3\nD:5:/root:1:1:-\nF:12:/root/a.json:1:2:1\nF:12:/root/b.json:1:3:1\n';
  assert.equal(encode(a.tx, a.evidence), expected);
  assert.equal(encode(b.tx, b.evidence), expected);
  assert.equal(digest(a.tx, a.evidence), createHash('sha256')
    .update('PALACO-BOOK1-FILESYSTEM-SHA256-V1\0' + expected, 'utf8').digest('hex'));
  assert.equal(digest(a.tx, a.evidence), digest(b.tx, b.evidence));
  assert.notEqual(digest(a.tx, a.evidence), digest(c.tx, c.evidence));
  assert.throws(() => encode(a.tx, b.evidence), /transaction mismatch/);
});

test('phase 203: manifest export rejects incomplete captured identities', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanFilesystemManifest: encode } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => []);
  assert.throws(() => encode(tx, evidence), /Incomplete test-tree filesystem manifest/);
});

test('phase 204: transaction commitment binds both digests and source under independent domain', async () => {
  const { createHash } = await import('node:crypto');
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: resource, digestScanResourceEnvelope: resourceDigest,
    digestScanFilesystemManifest: filesystemDigest, encodeScanTransactionCommitment: encode,
    digestScanTransactionCommitment: digest, verifyScanTransactionCommitment: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const scan = ino => {
    const tx = create();
    const evidence = execute(tx, '/root', () => [], null,
      () => ({ dev: 1, ino, isDirectory: () => true, isSymbolicLink: () => false }));
    return { tx, evidence };
  };
  const a = scan(1), b = scan(2), c = scan(1);
  const expected = 'PALACO-BOOK1-TRANSACTION-V1\nsource=EXTERNAL_SCAN\nresource=' +
    resourceDigest(resource(a.tx, a.evidence)) + '\nfilesystem=' +
    filesystemDigest(a.tx, a.evidence) + '\n';
  assert.equal(encode(a.tx, a.evidence), expected);
  const reference = createHash('sha256')
    .update('PALACO-BOOK1-TRANSACTION-SHA256-V1\0' + expected, 'utf8').digest('hex');
  assert.equal(digest(a.tx, a.evidence), reference);
  assert.equal(verify(a.tx, a.evidence, reference), true);
  assert.throws(() => verify(b.tx, b.evidence, reference), /transaction digest mismatch/);
  assert.throws(() => encode(a.tx, b.evidence), /transaction mismatch/);
  // Identical content is deliberately not a unique transaction nonce.
  assert.equal(digest(c.tx, c.evidence), reference);
});

test('phase 204: commitment rejects incomplete evidence and malformed reference digests', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    digestScanTransactionCommitment: digest, verifyScanTransactionCommitment: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => []);
  assert.throws(() => digest(tx, evidence), /Incomplete test-tree filesystem manifest/);
  for (const invalid of ['a'.repeat(63), 'A'.repeat(64), 'g'.repeat(64), null]) {
    assert.throws(() => verify(tx, evidence, invalid), /Invalid test-tree transaction digest/);
  }
});

test('phase 205: detached verification checks all components without granting custody', async () => {
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: resource, encodeScanFilesystemManifest: manifest,
    encodeScanTransactionCommitment: commitment, digestScanTransactionCommitment: digest,
    verifyDetachedScanEvidence: verify } = await import('../scripts/run-tests-bounded.mjs');
  const tx = create();
  const evidence = execute(tx, '/root', () => [], null,
    () => ({ dev: 1, ino: 1, isDirectory: () => true, isSymbolicLink: () => false }));
  const r = resource(tx, evidence), m = manifest(tx, evidence);
  const c = commitment(tx, evidence), d = digest(tx, evidence);
  const result = verify(r, m, c, d);
  assert.equal(result.integrity, 'VERIFIED');
  assert.equal(result.claimedSource, 'EXTERNAL_SCAN');
  assert.equal(result.custody, 'UNVERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.ok(Object.isFrozen(result));
  assert.throws(() => verify(r, m.replace(':1:1:-', ':1:2:-'), c, d), /Invalid detached/);
  assert.throws(() => verify(r.replace('pathUnits=5', 'pathUnits=6'), m, c, d), /Invalid detached/);
  assert.throws(() => verify(r, m, c.replace('EXTERNAL_SCAN', 'NATIVE_SCAN'), d), /Invalid detached/);
  assert.throws(() => verify(r, m, c, '0'.repeat(64)), /Invalid detached/);
});

test('phase 205: detached verification rejects self-consistently hashed noncanonical manifests', async () => {
  const { createHash } = await import('node:crypto');
  const { digestScanResourceEnvelope: digestResource, verifyDetachedScanEvidence: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const r = 'PALACO-BOOK1-RESOURCE-V1\nentries=1\ndescriptorChecks=0\npathUnits=12\n';
  const hash = (domain, value) => createHash('sha256').update(domain + '\0' + value, 'utf8').digest('hex');
  const check = m => {
    const c = 'PALACO-BOOK1-TRANSACTION-V1\nsource=NATIVE_SCAN\nresource=' + digestResource(r) +
      '\nfilesystem=' + hash('PALACO-BOOK1-FILESYSTEM-SHA256-V1', m) + '\n';
    return verify(r, m, c, hash('PALACO-BOOK1-TRANSACTION-SHA256-V1', c));
  };
  const header = 'PALACO-BOOK1-FILESYSTEM-V1\ncount=2\n';
  const valid = header + 'D:5:/root:1:1:-\nF:7:/root/a:1:2:1\n';
  assert.equal(check(valid).authorization, 'DENY');
  for (const invalid of [
    header + 'F:7:/root/a:1:2:1\nD:5:/root:1:1:-\n',
    valid.replace('D:5:', 'D:05:'), valid.replace(':1:2:1', ':1:2:-'),
    valid.replace('count=2', 'count=3'), valid + '\n',
    valid.replace(':1:2:1', ':1:9007199254740992:1'),
  ]) assert.throws(() => check(invalid), /Invalid detached/);
});

test('phase 206: persisted evidence round trip, no overwrite and corruption rejection', async () => {
  const { mkdtempSync, rmSync, readFileSync, writeFileSync, readdirSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: resource, encodeScanFilesystemManifest: manifest,
    encodeScanTransactionCommitment: commitment, digestScanTransactionCommitment: digest,
    persistDetachedScanEvidence: persist, readPersistedScanEvidence: read } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-evidence-test-'));
  try {
    const tx = create();
    const evidence = execute(tx, '/root', () => [], null,
      () => ({ dev: 1, ino: 1, isDirectory: () => true, isSymbolicLink: () => false }));
    const r = resource(tx, evidence), m = manifest(tx, evidence);
    const c = commitment(tx, evidence), d = digest(tx, evidence);
    const path = persist(directory, r, m, c, d);
    assert.equal(read(directory, d).authorization, 'DENY');
    assert.equal(read(directory, d).integrity, 'VERIFIED');
    const original = readFileSync(path, 'utf8');
    assert.throws(() => persist(directory, r, m, c, d), /EEXIST/);
    assert.equal(readFileSync(path, 'utf8'), original);
    assert.deepEqual(readdirSync(directory), [d + '.evidence']);
    writeFileSync(path, original.slice(0, -1));
    assert.throws(() => read(directory, d), /Invalid detached/);
    writeFileSync(path, Buffer.from([255]));
    assert.throws(() => read(directory, d), /Invalid stored evidence UTF-8/);
    assert.throws(() => read(directory, '../escape'), /Invalid stored evidence digest/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 206: persisted evidence rejects symlinks and oversized files', async () => {
  const { mkdtempSync, rmSync, writeFileSync, symlinkSync, truncateSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { readPersistedScanEvidence: read } = await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-evidence-test-'));
  try {
    const d = 'a'.repeat(64), target = join(directory, 'target');
    writeFileSync(target, 'fixture');
    const path = join(directory, d + '.evidence');
    symlinkSync(target, path);
    assert.throws(() => read(directory, d), /ELOOP/);
    rmSync(path);
    writeFileSync(path, '');
    truncateSync(path, 13000001);
    assert.throws(() => read(directory, d), /Invalid stored evidence file/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 207: historical ledger detects rollback, duplicate evidence and missing records', async () => {
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: resource, encodeScanFilesystemManifest: manifest,
    encodeScanTransactionCommitment: commitment, digestScanTransactionCommitment: digest,
    persistDetachedScanEvidence: persist, createEvidenceLedger: genesis,
    appendHistoricalEvidenceLedger: append, verifyHistoricalEvidenceLedger: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-ledger-test-'));
  try {
    const store = ino => {
      const tx = create();
      const evidence = execute(tx, '/root', () => [], null,
        () => ({ dev: 1, ino, isDirectory: () => true, isSymbolicLink: () => false }));
      const d = digest(tx, evidence);
      persist(directory, resource(tx, evidence), manifest(tx, evidence), commitment(tx, evidence), d);
      return d;
    };
    const a = store(1), b = store(2), g = genesis();
    const first = append(directory, g.ledger, g.count, g.head, a);
    const second = append(directory, first.ledger, first.count, first.head, b);
    assert.ok(second.ledger.startsWith(first.ledger));
    assert.equal(verify(directory, second.ledger, 2, second.head).authorization, 'DENY');
    assert.throws(() => verify(directory, first.ledger, 2, second.head), /Invalid historical/);
    assert.throws(() => verify(directory, second.ledger, 2, first.head), /Invalid historical/);
    assert.throws(() => verify(directory, second.ledger.replace(a, 'f'.repeat(64)), 2, second.head), /Invalid historical/);
    assert.throws(() => append(directory, second.ledger, 2, second.head, a), /Invalid historical/);
    rmSync(join(directory, a + '.evidence'));
    assert.throws(() => verify(directory, second.ledger, 2, second.head), /ENOENT/);
    assert.throws(() => append(directory, second.ledger, 2, second.head, 'c'.repeat(64)), /ENOENT/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 207: ledger anchors and canonical bounds fail closed', async () => {
  const { createEvidenceLedger: genesis, verifyHistoricalEvidenceLedger: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const g = genesis();
  assert.equal(verify('.', g.ledger, 0, g.head).count, 0);
  assert.throws(() => verify('.', g.ledger, -0, g.head), /Invalid historical/);
  assert.throws(() => verify('.', g.ledger, 1001, g.head), /Invalid historical/);
  assert.throws(() => verify('.', g.ledger + '\n', 0, g.head), /Invalid historical/);
  assert.throws(() => verify('.', g.ledger, 0, 'a'.repeat(64)), /Invalid historical/);
  assert.throws(() => verify('.', 'x'.repeat(210001), 0, g.head), /Invalid historical/);
});

test('phase 208: pinned Ed25519 checkpoint signature binds historical count and head', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeHistoricalEvidenceCheckpoint: encode,
    verifySignedHistoricalEvidenceCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
  const g = genesis();
  const message = 'PALACO-BOOK1-CHECKPOINT-ED25519-V1\0count=0\nhead=' + g.head + '\nsigner=' + fingerprint + '\n';
  assert.equal(encode(0, g.head, fingerprint), message);
  const signature = sign(null, Buffer.from(message), privateKey).toString('hex');
  const result = verify('.', g.ledger, 0, g.head, der.toString('hex'), fingerprint, signature);
  assert.equal(result.signature, 'VERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.throws(() => verify('.', g.ledger, 1, g.head, der.toString('hex'), fingerprint, signature), /signature mismatch/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, der.toString('hex'), 'f'.repeat(64), signature), /signer mismatch/);
  assert.throws(() => verify('.', g.ledger + '\n', 0, g.head, der.toString('hex'), fingerprint, signature), /Invalid historical evidence ledger/);
  const altered = (signature[0] === '0' ? '1' : '0') + signature.slice(1);
  assert.throws(() => verify('.', g.ledger, 0, g.head, der.toString('hex'), fingerprint, altered), /signature mismatch/);
});

test('phase 208: malformed keys and checkpoint values are rejected', async () => {
  const { createEvidenceLedger: genesis, encodeHistoricalEvidenceCheckpoint: encode,
    verifySignedHistoricalEvidenceCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const g = genesis(), fingerprint = 'a'.repeat(64);
  assert.throws(() => encode(-0, g.head, fingerprint), /Invalid historical/);
  assert.throws(() => encode(1001, g.head, fingerprint), /Invalid historical/);
  assert.throws(() => encode(0, fingerprint, fingerprint), /Invalid historical/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, 'a'.repeat(88), fingerprint, '0'.repeat(128)), /key or signature/);
});

test('phase 209: distinct pinned witnesses must sign the same checkpoint', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeHistoricalEvidenceCheckpoint: encode,
    verifyHistoricalEvidenceWitnessQuorum: verify } = await import('../scripts/run-tests-bounded.mjs');
  const g = genesis();
  const witness = count => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    return { member: { publicKeyHex: der.toString('hex'), fingerprint },
      signature: sign(null, Buffer.from(encode(count, g.head, fingerprint)), privateKey).toString('hex') };
  };
  const a = witness(0), b = witness(0), c = witness(1);
  const roster = [a.member, b.member], signatures = [a.signature, b.signature];
  const result = verify('.', g.ledger, 0, g.head, roster, signatures);
  assert.equal(result.signatureQuorum, 'VERIFIED');
  assert.equal(result.witnesses, 2);
  assert.equal(result.independence, 'UNVERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.throws(() => verify('.', g.ledger, 0, g.head, [a.member], [a.signature]), /witness quorum/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, [a.member, a.member], [a.signature, a.signature]), /witness quorum/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, [a.member, c.member], [a.signature, c.signature]), /witness quorum/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, roster, [b.signature, a.signature]), /witness quorum/);
  assert.throws(() => verify('.', g.ledger + '\n', 0, g.head, roster, signatures), /Invalid historical evidence ledger/);
});

test('phase 209: witness roster accessors, proxies and missing signatures fail closed', async () => {
  const { createEvidenceLedger: genesis, verifyHistoricalEvidenceWitnessQuorum: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const g = genesis();
  let calls = 0;
  const accessor = { get publicKeyHex() { calls++; return ''; }, fingerprint: 'a'.repeat(64) };
  assert.throws(() => verify('.', g.ledger, 0, g.head, [accessor, {}], ['0'.repeat(128), '0'.repeat(128)]), /witness quorum/);
  assert.equal(calls, 0);
  assert.throws(() => verify('.', g.ledger, 0, g.head, new Proxy([{}, {}], {}), ['', '']), /witness quorum/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, [{}, {}], ['']), /witness quorum/);
});

test('phase 210: integrated historical assurance verifies persisted evidence and signed membership', async () => {
  const { mkdtempSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createScanResourceTransaction: create, executeScanResourceTransaction: execute,
    encodeScanResourceEnvelope: resource, encodeScanFilesystemManifest: manifest,
    encodeScanTransactionCommitment: commitment, digestScanTransactionCommitment: digest,
    persistDetachedScanEvidence: persist, createEvidenceLedger: genesis,
    appendHistoricalEvidenceLedger: append, encodeHistoricalEvidenceCheckpoint: checkpoint,
    verifyIntegratedHistoricalEvidence: verify } = await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-integrated-test-'));
  try {
    const store = ino => {
      const tx = create();
      const evidence = execute(tx, '/root', () => [], null,
        () => ({ dev: 1, ino, isDirectory: () => true, isSymbolicLink: () => false }));
      const d = digest(tx, evidence);
      persist(directory, resource(tx, evidence), manifest(tx, evidence), commitment(tx, evidence), d);
      return d;
    };
    const a = store(1), b = store(2), outside = store(3);
    const g = genesis(), first = append(directory, g.ledger, g.count, g.head, a);
    const second = append(directory, first.ledger, first.count, first.head, b);
    const witness = () => {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const der = publicKey.export({ format: 'der', type: 'spki' });
      const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
      return { member: { publicKeyHex: der.toString('hex'), fingerprint },
        signature: sign(null, Buffer.from(checkpoint(second.count, second.head, fingerprint)), privateKey).toString('hex') };
    };
    const x = witness(), y = witness();
    const roster = [x.member, y.member], signatures = [x.signature, y.signature];
    const result = verify(directory, second.ledger, 2, second.head, roster, signatures, a);
    assert.equal(result.membership, 'VERIFIED');
    assert.equal(result.signatureQuorum, 'VERIFIED');
    assert.equal(result.authorization, 'DENY');
    assert.equal(result.freshness, 'UNVERIFIED');
    assert.equal(verify(directory, second.ledger, 2, second.head, roster, signatures, b).selectedDigest, b);
    assert.throws(() => verify(directory, second.ledger, 2, second.head, roster, signatures, outside), /absent from historical ledger/);
    assert.throws(() => verify(directory, first.ledger, 1, first.head, roster, signatures, a), /witness quorum/);
    assert.throws(() => verify(directory, second.ledger, 2, second.head, roster, [x.signature, x.signature], a), /witness quorum/);
    writeFileSync(join(directory, b + '.evidence'), 'corrupt');
    assert.throws(() => verify(directory, second.ledger, 2, second.head, roster, signatures, a), /Invalid stored evidence framing/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 210: empty history cannot attest selected evidence', async () => {
  const { createEvidenceLedger: genesis, verifyIntegratedHistoricalEvidence: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const g = genesis();
  assert.throws(() => verify('.', g.ledger, 0, g.head, [], [], 'a'.repeat(64)), /absent from historical ledger/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, [], [], '../escape'), /Invalid selected historical evidence digest/);
});

test('phase 211: canonical witness roster round trip and deterministic ordering', async () => {
  const { generateKeyPairSync, createHash } = await import('node:crypto');
  const { encodeTrustedWitnessRoster: encode, decodeTrustedWitnessRoster: decode } =
    await import('../scripts/run-tests-bounded.mjs');
  const member = () => {
    const { publicKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    return { publicKeyHex: der.toString('hex'), fingerprint: createHash('sha256')
      .update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex') };
  };
  const a = member(), b = member();
  const encoded = encode([a, b]);
  assert.equal(encode([b, a]), encoded);
  const decoded = decode(encoded);
  assert.equal(encode(decoded), encoded);
  assert.ok(Object.isFrozen(decoded));
  assert.ok(decoded.every(record => Object.isFrozen(record)));
  assert.throws(() => encode([a, a]), /Invalid canonical witness roster/);
  assert.throws(() => encode([a, { ...b, fingerprint: '0'.repeat(64) }]), /Invalid canonical witness roster/);
  const lines = encoded.trimEnd().split('\n');
  assert.throws(() => decode([lines[0], lines[1], lines[3], lines[2]].join('\n') + '\n'), /Invalid canonical witness roster/);
  assert.throws(() => decode(encoded + '\n'), /Invalid canonical witness roster/);
});

test('phase 211: roster accessor and proxy records are rejected without invocation', async () => {
  const { encodeTrustedWitnessRoster: encode, decodeTrustedWitnessRoster: decode } =
    await import('../scripts/run-tests-bounded.mjs');
  let calls = 0;
  const accessor = { get publicKeyHex() { calls++; return ''; }, fingerprint: '' };
  assert.throws(() => encode([accessor, {}]), /Invalid canonical witness roster/);
  assert.throws(() => encode([new Proxy({}, { ownKeys() { calls++; return []; } }), {}]), /Invalid canonical witness roster/);
  assert.equal(calls, 0);
  assert.throws(() => encode(new Array(2)), /Invalid canonical witness roster/);
  assert.throws(() => decode('x'.repeat(1401)), /Invalid canonical witness roster/);
  assert.throws(() => decode('PALACO-BOOK1-WITNESS-ROSTER-V1\ncount=1\n'), /Invalid canonical witness roster/);
});

test('phase 212: V2 checkpoint binds canonical roster and rejects roster substitution', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: encode,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: digest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint,
    encodeHistoricalEvidenceCheckpoint: legacy,
    verifyRosterBoundHistoricalCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    return { privateKey, member: { publicKeyHex: der.toString('hex'), fingerprint: createHash('sha256')
      .update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex') } };
  };
  const a = witness(), b = witness(), c = witness(), g = genesis();
  const encoded = encode([a.member, b.member]), pin = digest(encoded);
  assert.equal(pin, createHash('sha256').update('PALACO-BOOK1-WITNESS-ROSTER-SHA256-V1\0' + encoded).digest('hex'));
  const keys = new Map([a,b,c].map(w => [w.member.fingerprint, w.privateKey]));
  const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
    keys.get(m.fingerprint)).toString('hex'));
  assert.equal(verify('.', g.ledger, 0, g.head, encoded, pin, signatures).authorization, 'DENY');
  const alternate = encode([a.member, c.member]);
  assert.throws(() => verify('.', g.ledger, 0, g.head, alternate, pin, signatures), /Invalid roster-bound/);
  const mixed = decode(alternate).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint,
    m.fingerprint === a.member.fingerprint ? pin : digest(alternate))), keys.get(m.fingerprint)).toString('hex'));
  assert.throws(() => verify('.', g.ledger, 0, g.head, alternate, digest(alternate), mixed), /Invalid roster-bound/);
  const old = decode(encoded).map(m => sign(null, Buffer.from(legacy(0, g.head, m.fingerprint)),
    keys.get(m.fingerprint)).toString('hex'));
  assert.throws(() => verify('.', g.ledger, 0, g.head, encoded, pin, old), /Invalid roster-bound/);
  assert.throws(() => verify('.', g.ledger, 1, g.head, encoded, pin, signatures), /Invalid roster-bound/);
});

test('phase 212: malformed roster digest and signature accessors fail closed', async () => {
  const { generateKeyPairSync, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: encode,
    digestTrustedWitnessRoster: digest, encodeRosterBoundHistoricalCheckpoint: checkpoint,
    verifyRosterBoundHistoricalCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const member = () => {
    const der = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' });
    return { publicKeyHex: der.toString('hex'), fingerprint: createHash('sha256')
      .update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex') };
  };
  const a = member(), encoded = encode([a, member()]), pin = digest(encoded), g = genesis();
  assert.throws(() => checkpoint(0, g.head, a.fingerprint, 'A'.repeat(64)), /Invalid witness roster digest/);
  let calls = 0;
  const signatures = ['0'.repeat(128), '0'.repeat(128)];
  Object.defineProperty(signatures, '0', { get() { calls++; return ''; } });
  assert.throws(() => verify('.', g.ledger, 0, g.head, encoded, pin, signatures), /Invalid roster-bound/);
  assert.equal(calls, 0);
});

test('phase 213: revoked witness is rejected even with valid roster-bound signatures', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: encodeRoster,
    decodeTrustedWitnessRoster: decodeRoster, digestTrustedWitnessRoster: rosterDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeWitnessRevocations: encode,
    digestWitnessRevocations: digest, extendWitnessRevocations: extend,
    verifyRevocationAwareHistoricalCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    return { privateKey, member: { publicKeyHex: der.toString('hex'), fingerprint: createHash('sha256')
      .update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex') } };
  };
  const a = witness(), b = witness(), g = genesis();
  const roster = encodeRoster([a.member, b.member]), pin = rosterDigest(roster);
  const keys = new Map([a,b].map(w => [w.member.fingerprint, w.privateKey]));
  const signatures = decodeRoster(roster).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
    keys.get(m.fingerprint)).toString('hex'));
  const empty = encode([]), emptyPin = digest(empty);
  assert.equal(verify('.', g.ledger, 0, g.head, roster, pin, signatures, empty, emptyPin).authorization, 'DENY');
  const updated = extend(empty, emptyPin, a.member.fingerprint);
  assert.throws(() => verify('.', g.ledger, 0, g.head, roster, pin, signatures, updated.encoded, updated.digest), /Revoked historical/);
  assert.throws(() => verify('.', g.ledger, 0, g.head, roster, pin, signatures, empty, updated.digest), /revocation anchor mismatch/);
  assert.throws(() => extend(updated.encoded, updated.digest, a.member.fingerprint), /Invalid witness revocation/);
  assert.throws(() => extend(empty, updated.digest, b.member.fingerprint), /revocation anchor mismatch/);
});

test('phase 213: canonical cumulative revocations and malformed inputs', async () => {
  const { createHash } = await import('node:crypto');
  const { encodeWitnessRevocations: encode, decodeWitnessRevocations: decode,
    digestWitnessRevocations: digest, extendWitnessRevocations: extend } =
    await import('../scripts/run-tests-bounded.mjs');
  const a = 'a'.repeat(64), b = 'b'.repeat(64);
  const first = encode([b]), second = extend(first, digest(first), a);
  assert.equal(second.encoded, encode([a,b]));
  assert.deepEqual(decode(second.encoded), [a,b]);
  assert.ok(Object.isFrozen(decode(second.encoded)));
  assert.equal(second.digest, createHash('sha256')
    .update('PALACO-BOOK1-WITNESS-REVOCATION-SHA256-V1\0' + second.encoded).digest('hex'));
  assert.throws(() => encode([a,a]), /Invalid witness revocation/);
  assert.throws(() => decode(second.encoded + '\n'), /Invalid witness revocation/);
  assert.throws(() => decode('PALACO-BOOK1-WITNESS-REVOCATION-V1\ncount=2\n' + b + '\n' + a + '\n'), /Invalid witness revocation/);
  assert.throws(() => encode(['A'.repeat(64)]), /Invalid witness revocation/);
  assert.throws(() => encode(new Array(1001)), /Invalid witness revocation/);
  let calls = 0;
  const accessor = [a];
  Object.defineProperty(accessor, '0', { get() { calls++; return a; } });
  assert.throws(() => encode(accessor), /Invalid witness revocation/);
  assert.equal(calls, 0);
});

test('phase 214: dual-consent succession binds both rosters and preserves revocations', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { encodeTrustedWitnessRoster: roster, decodeTrustedWitnessRoster: decode,
    digestTrustedWitnessRoster: digest, encodeWitnessRevocations: rev,
    digestWitnessRevocations: revDigest, encodeWitnessSuccession: message,
    verifyWitnessSuccession: verify } = await import('../scripts/run-tests-bounded.mjs');
  const keys = new Map();
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    keys.set(fingerprint, privateKey);
    return { publicKeyHex: der.toString('hex'), fingerprint };
  };
  const a = witness(), b = witness(), c = witness(), d = witness();
  const old = roster([a,b]), next = roster([c,d]);
  const prior = rev(['a'.repeat(64)]), later = rev(['a'.repeat(64), a.fingerprint]);
  const oldPin = digest(old), oldRev = revDigest(prior);
  const signatures = (encoded, role, target = next, updated = later) =>
    decode(encoded).map(m => sign(null, Buffer.from(message(2, oldPin, digest(target),
      oldRev, revDigest(updated), role, m.fingerprint)), keys.get(m.fingerprint)).toString('hex'));
  const outgoing = signatures(old, 'OUTGOING'), incoming = signatures(next, 'INCOMING');
  const result = verify(2, old, oldPin, next, prior, oldRev, later, outgoing, incoming);
  assert.equal(result.succession, 'VERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.equal(result.rosterDigest, digest(next));
  assert.throws(() => verify(3, old, oldPin, next, prior, oldRev, later, outgoing, incoming), /Invalid witness succession/);
  assert.throws(() => verify(2, old, oldPin, next, prior, oldRev, later, incoming, outgoing), /Invalid witness succession/);
  assert.throws(() => verify(2, old, '0'.repeat(64), next, prior, oldRev, later, outgoing, incoming), /Invalid witness succession/);
  const dropped = rev([a.fingerprint]);
  assert.throws(() => verify(2, old, oldPin, next, prior, oldRev, dropped,
    signatures(old, 'OUTGOING', next, dropped), signatures(next, 'INCOMING', next, dropped)), /Invalid witness succession/);
  const revokedNext = rev(['a'.repeat(64), c.fingerprint]);
  assert.throws(() => verify(2, old, oldPin, next, prior, oldRev, revokedNext,
    signatures(old, 'OUTGOING', next, revokedNext), signatures(next, 'INCOMING', next, revokedNext)), /Invalid witness succession/);
});

test('phase 214: succession encoding rejects malformed generations and roles', async () => {
  const { encodeWitnessSuccession: encode } = await import('../scripts/run-tests-bounded.mjs');
  const a = 'a'.repeat(64), b = 'b'.repeat(64);
  assert.throws(() => encode(0, a, b, a, b, 'OUTGOING', a), /Invalid witness succession/);
  assert.throws(() => encode(1, a, a, a, b, 'OUTGOING', a), /Invalid witness succession/);
  assert.throws(() => encode(1, a, b, a, b, 'UNKNOWN', a), /Invalid witness succession/);
  assert.throws(() => encode(1, a, b, a, b, 'INCOMING', 'A'.repeat(64)), /Invalid witness succession/);
});

test('phase 215: signed freshness binds governance and rejects expired or future checkpoints', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    verifyFreshHistoricalCheckpoint: verify } = await import('../scripts/run-tests-bounded.mjs');
  const keys = new Map();
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    keys.set(fingerprint, privateKey);
    return { publicKeyHex: der.toString('hex'), fingerprint };
  };
  const a = witness(), b = witness(), t = witness(), g = genesis();
  const encoded = roster([a,b]), pin = rosterDigest(encoded), revoked = rev([]), rp = revDigest(revoked);
  const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
    keys.get(m.fingerprint)).toString('hex'));
  const timeSign = (who, r = rp) => sign(null, Buffer.from(freshness(2, 0, g.head, pin, r, 1000, 1300, who.fingerprint)),
    keys.get(who.fingerprint)).toString('hex');
  const sig = timeSign(t);
  const run = (now, who = t, signature = sig, generation = 2, encodedRev = revoked, revPin = rp) =>
    verify('.', g.ledger, 0, g.head, generation, encoded, pin, signatures, encodedRev, revPin,
      1000, 1300, now, who.publicKeyHex, who.fingerprint, signature);
  const result = run(1000);
  assert.equal(result.freshness, 'VERIFIED_AGAINST_SUPPLIED_TIME');
  assert.equal(result.authorization, 'DENY');
  assert.equal(run(1299).generation, 2);
  assert.throws(() => run(999), /Invalid checkpoint freshness/);
  assert.throws(() => run(1300), /Invalid checkpoint freshness/);
  assert.throws(() => run(1100, t, sig, 3), /Invalid checkpoint freshness/);
  assert.throws(() => run(1100, a, timeSign(a)), /Invalid checkpoint freshness/);
  const revokedTime = rev([t.fingerprint]), revokedPin = revDigest(revokedTime);
  assert.throws(() => run(1100, t, timeSign(t, revokedPin), 2, revokedTime, revokedPin), /Invalid checkpoint freshness/);
  assert.throws(() => run(1100, t, sig, 2, revokedTime, revokedPin), /Invalid checkpoint freshness/);
});

test('phase 215: freshness encoding requires bounded integer timestamps', async () => {
  const { createEvidenceLedger: genesis, encodeCheckpointFreshness: encode } =
    await import('../scripts/run-tests-bounded.mjs');
  const g = genesis(), pin = 'a'.repeat(64);
  assert.throws(() => encode(1, 0, g.head, pin, pin, 1000, 2801, pin), /Invalid checkpoint freshness/);
  assert.throws(() => encode(1, 0, g.head, pin, pin, 1000, 1000, pin), /Invalid checkpoint freshness/);
  assert.throws(() => encode(1, 0, g.head, pin, pin, 1000.5, 1200, pin), /Invalid checkpoint freshness/);
  assert.throws(() => encode(0, 0, g.head, pin, pin, 1000, 1200, pin), /Invalid checkpoint freshness/);
  assert.ok(encode(1, 0, g.head, pin, pin, 1000, 2800, pin).includes('expiresAt=2800'));
});

test('phase 216: monotonic governance advance pins prior state and requires fresh signatures', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: digest, verifyMonotonicGovernanceAdvance: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const keys = new Map();
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    keys.set(fingerprint, privateKey);
    return { publicKeyHex: der.toString('hex'), fingerprint };
  };
  const a = witness(), b = witness(), t = witness(), g = genesis();
  const encoded = roster([a,b]), pin = rosterDigest(encoded), revoked = rev([]), rp = revDigest(revoked);
  const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encoded,
    revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
  const oldPin = digest(1, 0, g.head, pin, rp, 900, t.fingerprint);
  const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
    keys.get(m.fingerprint)).toString('hex'));
  const timeSignature = sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, 1000, 1300, t.fingerprint)),
    keys.get(t.fingerprint)).toString('hex');
  const next = { ...old, generation: 2, issuedAt: 1000, expiresAt: 1300, signatures, timeSignature };
  const run = (candidate = next, previous = old, anchor = oldPin, now = 1100) =>
    verify('.', previous, anchor, candidate, now, t.publicKeyHex, [], []);
  const result = run();
  assert.equal(result.continuity, 'VERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.equal(result.previousDigest, oldPin);
  assert.equal(result.digest, digest(2, 0, g.head, pin, rp, 1000, t.fingerprint));
  assert.throws(() => run({ ...next, generation: 1 }), /Invalid monotonic/);
  assert.throws(() => run({ ...next, generation: 3 }), /Invalid monotonic/);
  assert.throws(() => run({ ...next, issuedAt: 900 }), /Invalid monotonic/);
  assert.throws(() => run(next, old, '0'.repeat(64)), /Invalid monotonic/);
  assert.throws(() => run({ ...next, timeFingerprint: a.fingerprint }), /Invalid monotonic/);
  assert.throws(() => run({ ...next, revocations: rev([a.fingerprint]) }), /Invalid monotonic/);
  assert.throws(() => run(next, old, oldPin, 1300), /Invalid checkpoint freshness/);
  let calls = 0;
  const accessor = { ...old, get generation() { calls++; return 1; } };
  assert.throws(() => run(next, accessor), /Invalid monotonic/);
  assert.equal(calls, 0);
});

test('phase 216: governance state digest binds all anchor fields and rejects unsafe timestamps', async () => {
  const { createEvidenceLedger: genesis, digestGovernanceState: digest } =
    await import('../scripts/run-tests-bounded.mjs');
  const { createHash } = await import('node:crypto');
  const g = genesis(), a = 'a'.repeat(64), b = 'b'.repeat(64), c = 'c'.repeat(64);
  const expected = createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-STATE-SHA256-V1\0generation=1\ncount=0\nhead=' +
    g.head + '\nroster=' + a + '\nrevocations=' + b + '\nissuedAt=1000\ntimeSigner=' + c + '\n').digest('hex');
  assert.equal(digest(1, 0, g.head, a, b, 1000, c), expected);
  assert.notEqual(digest(2, 0, g.head, a, b, 1000, c), expected);
  assert.notEqual(digest(1, 0, g.head, a, b, 1001, c), expected);
  assert.throws(() => digest(1, 0, g.head, a, b, Number.MAX_SAFE_INTEGER, c), /Invalid governance state timestamp/);
  assert.throws(() => digest(1, 0, g.head, a, b, -0, c), /Invalid governance state timestamp/);
});

test('phase 217: independently verified siblings detect split view without selecting a winner', async () => {
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: digest, compareVerifiedGovernanceAdvances: compare } =
    await import('../scripts/run-tests-bounded.mjs');
  const keys = new Map();
  const witness = () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    keys.set(fingerprint, privateKey);
    return { publicKeyHex: der.toString('hex'), fingerprint };
  };
  const a = witness(), b = witness(), t = witness(), g = genesis();
  const encoded = roster([a,b]), pin = rosterDigest(encoded), revoked = rev([]), rp = revDigest(revoked);
  const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encoded,
    revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
  const oldPin = digest(1, 0, g.head, pin, rp, 900, t.fingerprint);
  const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
    keys.get(m.fingerprint)).toString('hex'));
  const candidate = issuedAt => ({ ...old, generation: 2, issuedAt, expiresAt: 1300, signatures,
    timeSignature: sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, issuedAt, 1300, t.fingerprint)),
      keys.get(t.fingerprint)).toString('hex') });
  const left = candidate(1000), right = candidate(1001);
  const run = (x, y) => compare('.', old, oldPin, x, y, 1100, t.publicKeyHex, [], [], [], []);
  const conflict = run(left, right);
  assert.equal(conflict.verdict, 'SPLIT_VIEW');
  assert.equal(conflict.disposition, 'QUARANTINE_REQUIRED');
  assert.equal(conflict.authorization, 'DENY');
  assert.equal(conflict.comparisonDigest, run(right, left).comparisonDigest);
  assert.equal(conflict.comparisonDigest, createHash('sha256')
    .update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0previous=' + oldPin +
      '\ngeneration=2\nfirst=' + conflict.firstDigest + '\nsecond=' + conflict.secondDigest + '\n').digest('hex'));
  assert.ok(conflict.firstDigest < conflict.secondDigest);
  assert.ok(Object.isFrozen(conflict));
  assert.equal(run(left, left).verdict, 'MATCH');
  assert.equal(run(left, left).disposition, 'NO_CONFLICT_OBSERVED');
  assert.throws(() => run(left, { ...right, timeSignature: '0'.repeat(128) }), /Invalid checkpoint freshness/);
  assert.throws(() => run(left, { ...right, generation: 3 }), /Invalid monotonic/);
  assert.throws(() => run(left, { ...right, issuedAt: 999 }), /Invalid checkpoint freshness/);
});

test('phase 218: durable governance CAS rejects stale writers and preserves the published anchor', async () => {
  const { mkdtempSync, rmSync, writeFileSync, readdirSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: digest, initializeGovernanceHead: initialize,
    readGovernanceAnchor: read, compareAndSwapGovernanceHead: swap } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-governance-cas-'));
  try {
    const keys = new Map();
    const witness = () => {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const der = publicKey.export({ format: 'der', type: 'spki' });
      const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
      keys.set(fingerprint, privateKey);
      return { publicKeyHex: der.toString('hex'), fingerprint };
    };
    const a = witness(), b = witness(), t = witness(), g = genesis();
    const encoded = roster([a,b]), pin = rosterDigest(encoded), revoked = rev([]), rp = revDigest(revoked);
    const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encoded,
      revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
    const oldPin = digest(1, 0, g.head, pin, rp, 900, t.fingerprint);
    const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
      keys.get(m.fingerprint)).toString('hex'));
    const timeSignature = sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, 1000, 1300, t.fingerprint)),
      keys.get(t.fingerprint)).toString('hex');
    const next = { ...old, generation: 2, issuedAt: 1000, expiresAt: 1300, signatures, timeSignature };
    const run = candidate => swap(directory, old, oldPin, candidate, 1100, t.publicKeyHex, [], []);
    assert.equal(initialize(directory, oldPin).authorization, 'DENY');
    assert.throws(() => initialize(directory, oldPin), /EEXIST/);
    assert.equal(read(directory), oldPin);
    assert.throws(() => run({ ...next, timeSignature: '0'.repeat(128) }), /Invalid checkpoint freshness/);
    assert.equal(read(directory), oldPin);
    const lock = join(directory, 'governance.lock');
    writeFileSync(lock, '', { flag: 'wx' });
    assert.throws(() => run(next), /EEXIST/);
    assert.equal(read(directory), oldPin);
    rmSync(lock);
    const result = run(next);
    assert.equal(result.storage, 'PUBLISHED');
    assert.equal(result.authorization, 'DENY');
    assert.equal(read(directory), digest(2, 0, g.head, pin, rp, 1000, t.fingerprint));
    assert.throws(() => run(next), /Stored governance anchor mismatch/);
    assert.equal(read(directory), result.digest);
    assert.deepEqual(readdirSync(directory), ['governance.head']);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 218: governance head rejects malformed content and symbolic links', async () => {
  const { mkdtempSync, rmSync, writeFileSync, symlinkSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { initializeGovernanceHead: initialize, readGovernanceAnchor: read } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-governance-head-'));
  try {
    assert.throws(() => initialize(directory, 'A'.repeat(64)), /Invalid initial governance anchor/);
    const path = join(directory, 'governance.head');
    writeFileSync(path, 'A'.repeat(64) + '\n');
    assert.throws(() => read(directory), /Invalid stored governance head/);
    rmSync(path);
    const target = join(directory, 'target');
    writeFileSync(target, 'a'.repeat(64) + '\n');
    symlinkSync(target, path);
    assert.throws(() => read(directory), /ELOOP/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 219: recovery attestation binds observed head, lock and independent challenge', async () => {
  const { mkdtempSync, rmSync, writeFileSync, existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { initializeGovernanceHead: initialize, observeGovernanceRecovery: observe,
    encodeGovernanceRecoveryAttestation: encode, verifyGovernanceRecoveryAttestation: verify } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-recovery-test-'));
  try {
    const previous = 'a'.repeat(64), next = 'b'.repeat(64), challenge = 'c'.repeat(64);
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const der = publicKey.export({ format: 'der', type: 'spki' });
    const pin = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
    initialize(directory, previous);
    const lock = join(directory, 'governance.lock');
    writeFileSync(lock, '', { flag: 'wx' });
    const message = encode(previous, next, previous, true, challenge, pin);
    const signature = sign(null, Buffer.from(message), privateKey).toString('hex');
    const run = (nonce = challenge, fingerprint = pin, sig = signature) =>
      verify(directory, previous, next, nonce, der.toString('hex'), fingerprint, sig);
    const result = run();
    assert.equal(result.disposition, 'PREVIOUS_HEAD');
    assert.equal(result.signature, 'VERIFIED');
    assert.equal(result.writerDeath, 'UNVERIFIED');
    assert.equal(result.recoveryExecution, 'BLOCKED');
    assert.equal(result.authorization, 'DENY');
    assert.ok(existsSync(lock));
    assert.throws(() => run('d'.repeat(64)), /Invalid recovery attestation/);
    assert.throws(() => run(challenge, 'd'.repeat(64)), /Invalid recovery attestation/);
    rmSync(lock);
    assert.throws(() => run(), /Invalid recovery attestation/);
    writeFileSync(join(directory, 'governance.head'), next + '\n');
    assert.equal(observe(directory, previous, next).disposition, 'NEXT_HEAD');
    const nextSig = sign(null, Buffer.from(encode(previous, next, next, false, challenge, pin)), privateKey).toString('hex');
    assert.equal(run(challenge, pin, nextSig).disposition, 'NEXT_HEAD');
    assert.throws(() => run(), /Invalid recovery attestation/);
    writeFileSync(join(directory, 'governance.head'), 'e'.repeat(64) + '\n');
    assert.equal(observe(directory, previous, next).disposition, 'UNEXPECTED_HEAD');
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 219: recovery rejects malformed locks and invalid anchors', async () => {
  const { mkdtempSync, rmSync, writeFileSync, symlinkSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { initializeGovernanceHead: initialize, observeGovernanceRecovery: observe,
    encodeGovernanceRecoveryAttestation: encode } = await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-recovery-lock-'));
  try {
    const a = 'a'.repeat(64), b = 'b'.repeat(64);
    initialize(directory, a);
    assert.throws(() => observe(directory, a, a), /Invalid governance recovery anchors/);
    assert.throws(() => encode(a, b, a, 1, a, b), /Invalid recovery attestation/);
    const lock = join(directory, 'governance.lock');
    writeFileSync(lock, 'unexpected');
    assert.throws(() => observe(directory, a, b), /Invalid governance recovery lock/);
    rmSync(lock);
    symlinkSync(join(directory, 'governance.head'), lock);
    assert.throws(() => observe(directory, a, b), /Invalid governance recovery lock/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 220: sovereign review binds verified siblings and independent recovery observation', async () => {
  const { mkdtempSync, rmSync, writeFileSync, existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: digest, initializeGovernanceHead: initialize,
    readGovernanceAnchor: read, encodeGovernanceRecoveryAttestation: recovery,
    reviewSovereignGovernance: review } = await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-sovereign-review-'));
  try {
    const keys = new Map();
    const witness = () => {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const der = publicKey.export({ format: 'der', type: 'spki' });
      const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
      keys.set(fingerprint, privateKey);
      return { publicKeyHex: der.toString('hex'), fingerprint };
    };
    const a = witness(), b = witness(), t = witness(), r = witness(), g = genesis();
    const encoded = roster([a,b]), pin = rosterDigest(encoded), revoked = rev([]), rp = revDigest(revoked);
    const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encoded,
      revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
    const oldPin = digest(1, 0, g.head, pin, rp, 900, t.fingerprint);
    const signatures = decode(encoded).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
      keys.get(m.fingerprint)).toString('hex'));
    const candidate = issuedAt => ({ ...old, generation: 2, issuedAt, expiresAt: 1300, signatures,
      timeSignature: sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, issuedAt, 1300, t.fingerprint)),
        keys.get(t.fingerprint)).toString('hex') });
    const left = candidate(1000), right = candidate(1001);
    const selected = digest(2, 0, g.head, pin, rp, 1000, t.fingerprint);
    const challenge = 'c'.repeat(64);
    initialize(directory, oldPin);
    const lock = join(directory, 'governance.lock');
    writeFileSync(lock, '', { flag: 'wx' });
    const signature = (who, observed = oldPin, present = true) => sign(null,
      Buffer.from(recovery(oldPin, selected, observed, present, challenge, who.fingerprint)),
      keys.get(who.fingerprint)).toString('hex');
    const run = (other = right, who = r, sig = signature(r), chosen = selected, nonce = challenge) =>
      review(directory, old, oldPin, left, other, 1100, t.publicKeyHex, [], [], [], [],
        chosen, nonce, who.publicKeyHex, who.fingerprint, sig);
    const conflict = run();
    assert.equal(conflict.comparisonVerdict, 'SPLIT_VIEW');
    assert.equal(conflict.disposition, 'QUARANTINE_REQUIRED');
    assert.equal(conflict.recoveryExecution, 'BLOCKED');
    assert.equal(conflict.authorization, 'DENY');
    assert.ok(Object.isFrozen(conflict));
    assert.equal(run(left).disposition, 'REVIEW_REQUIRED');
    assert.throws(() => run(right, a, signature(a)), /Recovery signer role overlap/);
    assert.throws(() => run(right, t, signature(t)), /Recovery signer role overlap/);
    assert.throws(() => run(right, r, signature(r), 'f'.repeat(64)), /Recovery candidate absent/);
    assert.throws(() => run(right, r, signature(r), selected, 'd'.repeat(64)), /Invalid recovery attestation/);
    assert.equal(read(directory), oldPin);
    assert.ok(existsSync(lock));
    writeFileSync(join(directory, 'governance.head'), 'e'.repeat(64) + '\n');
    assert.equal(run(left, r, signature(r, 'e'.repeat(64))).disposition, 'QUARANTINE_REQUIRED');
    assert.throws(() => run(), /Invalid recovery attestation/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 221: canonical review envelope derives verdict and does not claim source custody', async () => {
  const { createHash } = await import('node:crypto');
  const { encodeGovernanceReviewEnvelope: encode, decodeGovernanceReviewEnvelope: decode } =
    await import('../scripts/run-tests-bounded.mjs');
  const previousDigest = 'a'.repeat(64), firstDigest = 'b'.repeat(64), secondDigest = 'c'.repeat(64);
  const comparisonDigest = createHash('sha256')
    .update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0previous=' + previousDigest +
      '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + secondDigest + '\n').digest('hex');
  const review = { generation: 2, previousDigest, firstDigest, secondDigest, comparisonDigest,
    selectedNextDigest: firstDigest, observedDigest: previousDigest, lockPresent: true,
    authorization: 'ALLOW', sourceEvidence: 'VERIFIED', comparisonVerdict: 'MATCH' };
  const encoded = encode(review), result = decode(encoded);
  assert.equal(encode(result), encoded);
  assert.equal(result.comparisonVerdict, 'SPLIT_VIEW');
  assert.equal(result.recoveryDisposition, 'PREVIOUS_HEAD');
  assert.equal(result.disposition, 'QUARANTINE_REQUIRED');
  assert.equal(result.sourceEvidence, 'UNVERIFIED');
  assert.equal(result.custody, 'UNVERIFIED');
  assert.equal(result.authorization, 'DENY');
  assert.ok(Object.isFrozen(result));
  assert.equal(Object.getPrototypeOf(result), null);
  assert.throws(() => encode({ ...review, comparisonDigest: 'd'.repeat(64) }), /Invalid governance review envelope/);
  assert.throws(() => encode({ ...review, selectedNextDigest: 'd'.repeat(64) }), /Invalid governance review envelope/);
  assert.throws(() => encode({ ...review, firstDigest: secondDigest, secondDigest: firstDigest }), /Invalid governance review envelope/);
  assert.throws(() => decode(encoded + '\n'), /Invalid governance review envelope/);
  assert.throws(() => decode(encoded.replace('generation=2', 'generation=02')), /Invalid governance review envelope/);
  assert.throws(() => decode(encoded.replace('lock=1', 'lock=true')), /Invalid governance review envelope/);
});

test('phase 221: matching states still require review and malformed descriptors fail closed', async () => {
  const { createHash } = await import('node:crypto');
  const { encodeGovernanceReviewEnvelope: encode, decodeGovernanceReviewEnvelope: decode } =
    await import('../scripts/run-tests-bounded.mjs');
  const previousDigest = 'a'.repeat(64), firstDigest = 'b'.repeat(64);
  const comparisonDigest = createHash('sha256')
    .update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0previous=' + previousDigest +
      '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + firstDigest + '\n').digest('hex');
  const review = { generation: 2, previousDigest, firstDigest, secondDigest: firstDigest, comparisonDigest,
    selectedNextDigest: firstDigest, observedDigest: firstDigest, lockPresent: false };
  assert.equal(decode(encode(review)).disposition, 'REVIEW_REQUIRED');
  assert.equal(decode(encode({ ...review, observedDigest: 'c'.repeat(64) })).disposition, 'QUARANTINE_REQUIRED');
  let calls = 0;
  const accessor = { ...review, get generation() { calls++; return 2; } };
  assert.throws(() => encode(accessor), /Invalid governance review envelope/);
  assert.throws(() => encode(new Proxy(review, { getOwnPropertyDescriptor() { calls++; return undefined; } })), /Invalid governance review envelope/);
  assert.equal(calls, 0);
  assert.throws(() => decode('x'.repeat(601)), /Invalid governance review envelope/);
});

test('phase 222: review commitment detects canonical changes without claiming provenance', async () => {
  const { createHash } = await import('node:crypto');
  const { encodeGovernanceReviewEnvelope: encode, digestGovernanceReviewEnvelope: digest,
    verifyGovernanceReviewCommitment: verify } = await import('../scripts/run-tests-bounded.mjs');
  const previousDigest = 'a'.repeat(64), firstDigest = 'b'.repeat(64), secondDigest = 'c'.repeat(64);
  const comparisonDigest = createHash('sha256')
    .update('PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0previous=' + previousDigest +
      '\ngeneration=2\nfirst=' + firstDigest + '\nsecond=' + secondDigest + '\n').digest('hex');
  const review = { generation: 2, previousDigest, firstDigest, secondDigest, comparisonDigest,
    selectedNextDigest: firstDigest, observedDigest: previousDigest, lockPresent: true };
  const encoded = encode(review), pin = digest(encoded);
  assert.equal(pin, createHash('sha256').update('PALACO-BOOK1-GOVERNANCE-REVIEW-SHA256-V1\0' + encoded).digest('hex'));
  const verified = verify(encoded, pin);
  assert.equal(verified.integrity, 'VERIFIED_AGAINST_SUPPLIED_DIGEST');
  assert.equal(verified.sourceEvidence, 'UNVERIFIED');
  assert.equal(verified.custody, 'UNVERIFIED');
  assert.equal(verified.authorization, 'DENY');
  assert.ok(Object.isFrozen(verified));
  for (const change of [{ lockPresent: false }, { observedDigest: secondDigest }, { selectedNextDigest: secondDigest }]) {
    const changed = encode({ ...review, ...change });
    assert.notEqual(digest(changed), pin);
    assert.throws(() => verify(changed, pin), /Governance review commitment mismatch/);
  }
  assert.throws(() => verify(encoded, pin.toUpperCase()), /Governance review commitment mismatch/);
  assert.throws(() => digest(encoded + '\n'), /Invalid governance review envelope/);
});

test('phase 222: source reproduction distinguishes committed counterfeit from current signed observation', async () => {
  const { mkdtempSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: stateDigest, initializeGovernanceHead: initialize,
    encodeGovernanceRecoveryAttestation: recovery, reviewSovereignGovernance: review,
    encodeGovernanceReviewEnvelope: encode, digestGovernanceReviewEnvelope: digest,
    verifyGovernanceReviewCommitment: verify, reverifyGovernanceReviewCommitment: reverify } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-review-commitment-'));
  try {
    const keys = new Map();
    const witness = () => {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const der = publicKey.export({ format: 'der', type: 'spki' });
      const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
      keys.set(fingerprint, privateKey);
      return { publicKeyHex: der.toString('hex'), fingerprint };
    };
    const a = witness(), b = witness(), t = witness(), r = witness(), g = genesis();
    const encodedRoster = roster([a,b]), pin = rosterDigest(encodedRoster), revoked = rev([]), rp = revDigest(revoked);
    const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encodedRoster,
      revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
    const oldPin = stateDigest(1, 0, g.head, pin, rp, 900, t.fingerprint);
    const signatures = decode(encodedRoster).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
      keys.get(m.fingerprint)).toString('hex'));
    const next = { ...old, generation: 2, issuedAt: 1000, expiresAt: 1300, signatures,
      timeSignature: sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, 1000, 1300, t.fingerprint)),
        keys.get(t.fingerprint)).toString('hex') };
    const selected = stateDigest(2, 0, g.head, pin, rp, 1000, t.fingerprint);
    const challenge = 'c'.repeat(64);
    initialize(directory, oldPin);
    const signature = sign(null, Buffer.from(recovery(oldPin, selected, oldPin, false, challenge, r.fingerprint)),
      keys.get(r.fingerprint)).toString('hex');
    const args = [directory, old, oldPin, next, next, 1100, t.publicKeyHex, [], [], [], [],
      selected, challenge, r.publicKeyHex, r.fingerprint, signature];
    const live = review(...args), encoded = encode(live), commitment = digest(encoded);
    const result = reverify(encoded, commitment, ...args);
    assert.equal(result.sourceEvidence, 'REVERIFIED');
    assert.equal(result.observation, 'REPRODUCED');
    assert.equal(result.custody, 'UNVERIFIED');
    assert.equal(result.authorization, 'DENY');
    const fake = encode({ ...live, lockPresent: true });
    assert.equal(verify(fake, digest(fake)).sourceEvidence, 'UNVERIFIED');
    assert.throws(() => reverify(fake, digest(fake), ...args), /Governance review source reproduction mismatch/);
    writeFileSync(join(directory, 'governance.lock'), '', { flag: 'wx' });
    assert.throws(() => reverify(encoded, commitment, ...args), /Invalid recovery attestation/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 223: durable quarantine publication requires reproduced conflict and never overwrites', async () => {
  const { mkdtempSync, rmSync, writeFileSync, readdirSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateKeyPairSync, sign, createHash } = await import('node:crypto');
  const { createEvidenceLedger: genesis, encodeTrustedWitnessRoster: roster,
    decodeTrustedWitnessRoster: decode, digestTrustedWitnessRoster: rosterDigest,
    encodeWitnessRevocations: rev, digestWitnessRevocations: revDigest,
    encodeRosterBoundHistoricalCheckpoint: checkpoint, encodeCheckpointFreshness: freshness,
    digestGovernanceState: stateDigest, initializeGovernanceHead: initialize,
    encodeGovernanceRecoveryAttestation: recovery, reviewSovereignGovernance: review,
    encodeGovernanceReviewEnvelope: encode, digestGovernanceReviewEnvelope: digest,
    persistGovernanceQuarantine: persist, readGovernanceQuarantine: read } =
    await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-quarantine-test-'));
  try {
    const keys = new Map();
    const witness = () => {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const der = publicKey.export({ format: 'der', type: 'spki' });
      const fingerprint = createHash('sha256').update('PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0').update(der).digest('hex');
      keys.set(fingerprint, privateKey);
      return { publicKeyHex: der.toString('hex'), fingerprint };
    };
    const a = witness(), b = witness(), t = witness(), r = witness(), g = genesis();
    const encodedRoster = roster([a,b]), pin = rosterDigest(encodedRoster), revoked = rev([]), rp = revDigest(revoked);
    const old = { generation: 1, ledger: g.ledger, count: 0, head: g.head, roster: encodedRoster,
      revocations: revoked, issuedAt: 900, timeFingerprint: t.fingerprint };
    const oldPin = stateDigest(1, 0, g.head, pin, rp, 900, t.fingerprint);
    const signatures = decode(encodedRoster).map(m => sign(null, Buffer.from(checkpoint(0, g.head, m.fingerprint, pin)),
      keys.get(m.fingerprint)).toString('hex'));
    const candidate = issuedAt => ({ ...old, generation: 2, issuedAt, expiresAt: 1300, signatures,
      timeSignature: sign(null, Buffer.from(freshness(2, 0, g.head, pin, rp, issuedAt, 1300, t.fingerprint)),
        keys.get(t.fingerprint)).toString('hex') });
    const left = candidate(1000), right = candidate(1001);
    const selected = stateDigest(2, 0, g.head, pin, rp, 1000, t.fingerprint), challenge = 'c'.repeat(64);
    initialize(directory, oldPin);
    const signature = sign(null, Buffer.from(recovery(oldPin, selected, oldPin, false, challenge, r.fingerprint)),
      keys.get(r.fingerprint)).toString('hex');
    const args = other => [directory, old, oldPin, left, other, 1100, t.publicKeyHex, [], [], [], [],
      selected, challenge, r.publicKeyHex, r.fingerprint, signature];
    const live = review(...args(right)), encoded = encode(live), id = digest(encoded);
    const match = encode(review(...args(left)));
    assert.throws(() => persist(match, digest(match), ...args(left)), /Governance quarantine not required/);
    const fake = encode({ ...live, lockPresent: true });
    assert.throws(() => persist(fake, digest(fake), ...args(right)), /source reproduction mismatch/);
    assert.deepEqual(readdirSync(directory), ['governance.head']);
    assert.equal(persist(encoded, id, ...args(right)).storage, 'PUBLISHED');
    assert.equal(read(directory, id).disposition, 'QUARANTINE_REQUIRED');
    assert.equal(read(directory, id).sourceEvidence, 'UNVERIFIED');
    assert.equal(read(directory, id).authorization, 'DENY');
    assert.throws(() => persist(encoded, id, ...args(right)), /EEXIST/);
    assert.equal(read(directory, id).digest, id);
    writeFileSync(join(directory, id + '.quarantine'), fake);
    assert.throws(() => read(directory, id), /Governance review commitment mismatch/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('phase 223: quarantine reads reject malformed paths, oversized files and symbolic links', async () => {
  const { mkdtempSync, rmSync, writeFileSync, symlinkSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { readGovernanceQuarantine: read } = await import('../scripts/run-tests-bounded.mjs');
  const directory = mkdtempSync(join(tmpdir(), 'palaco-quarantine-invalid-'));
  try {
    const pin = 'a'.repeat(64), path = join(directory, pin + '.quarantine');
    assert.throws(() => read(directory, '../escape'), /Invalid stored governance quarantine/);
    writeFileSync(path, 'x'.repeat(601));
    assert.throws(() => read(directory, pin), /Invalid stored governance quarantine/);
    rmSync(path);
    const target = join(directory, 'target');
    writeFileSync(target, 'x');
    symlinkSync(target, path);
    assert.throws(() => read(directory, pin), /ELOOP/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
