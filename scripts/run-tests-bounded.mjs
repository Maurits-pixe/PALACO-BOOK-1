#!/usr/bin/env node
// Fail closed and identify the exact test file that stalls CI.
// All .test.mjs and .test.ts files are mandatory; no retries or skips.
import { readdirSync, lstatSync, mkdtempSync, writeFileSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync, execFileSync } from 'node:child_process';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { types as utilTypes } from 'node:util';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { openSync, closeSync, fsyncSync, fstatSync, readSync, linkSync, renameSync, unlinkSync, constants as fsConstants } from 'node:fs';

// Pin the intrinsic invocation operation before metadata callbacks execute.
const applyPredicate = Reflect.apply;
const resourceHashProbe = createHash('sha256');
const resourceHashUpdate = resourceHashProbe.update;
const resourceHashDigest = resourceHashProbe.digest;
applyPredicate(resourceHashDigest, resourceHashProbe, ['hex']);
const isSafeIdentityInteger = Number.isSafeInteger;
const freezeSnapshot = Object.freeze;
const resourceIsFrozen = Object.isFrozen;
const resourceOwnKeys = Reflect.ownKeys;
const sortExecutionNames = Array.prototype.sort;
const executionStringEndsWith = String.prototype.endsWith;
const executionStringStartsWith = String.prototype.startsWith;
const executionStringSlice = String.prototype.slice;
const executionStringIncludes = String.prototype.includes;
const executionRegExpExec = RegExp.prototype.exec;
const portableNormalize = String.prototype.normalize;
const portableLowerCase = String.prototype.toLowerCase;
const portableCharCodeAt = String.prototype.charCodeAt;
const portableByteLength = Buffer.byteLength;
const portableBuffer = Buffer;
function portableMatches(pattern, value) {
  return applyPredicate(executionRegExpExec, pattern, [value]) !== null;
}
function portableUtf8Length(value) {
  return applyPredicate(portableByteLength, portableBuffer, [value, 'utf8']);
}

const executionSuffixPattern = /\.test\.(?:mjs|ts)$/;
const executionTrackedPattern = /^tests\/[^/]+\.test\.(?:mjs|ts)$/;
function hasExecutionTestSuffix(name) {
  return applyPredicate(executionRegExpExec, executionSuffixPattern, [name]) !== null;
}
function isTypeScriptExecutionName(name) {
  return applyPredicate(executionStringEndsWith, name, ['.test.ts']);
}
function appendExecutionValue(values, value) {
  defineInventoryProperty(values, values.length, {
    __proto__: null, value, enumerable: true, writable: true, configurable: true,
  });
}

const isInventoryArray = Array.isArray;
const isInventoryProxy = utilTypes.isProxy;
const getMetadataPrototype = Object.getPrototypeOf;
const MAX_METADATA_PROTOTYPE_DEPTH = 64;

// Check each object before asking for its prototype, so a proxy trap is never
// used to establish the safety of the chain itself.
function hasSafeMetadataPrototypeChain(value) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false;
  let current = value;
  for (let depth = 0; depth < MAX_METADATA_PROTOTYPE_DEPTH; depth++) {
    if (isInventoryProxy(current)) return false;
    current = getMetadataPrototype(current);
    if (current === null) return true;
  }
  return false;
}

const ownDescriptor = Object.getOwnPropertyDescriptor;
const sameDescriptorValue = Object.is;
const defineInventoryProperty = Object.defineProperty;
const hasOwnInventoryProperty = Object.hasOwn;
const MAX_SECURITY_PATHS = 100_000;
const mapGet = Map.prototype.get;
const mapSet = Map.prototype.set;
const mapHas = Map.prototype.has;
const setHas = Set.prototype.has;
const setAdd = Set.prototype.add;
const IdentityMap = Map;
const IdentitySet = Set;
const mapSizeGetter = Object.getOwnPropertyDescriptor(Map.prototype, 'size').get;
const setSizeGetter = Object.getOwnPropertyDescriptor(Set.prototype, 'size').get;
const mapEntries = Map.prototype.entries;
const mapIteratorNext = Object.getPrototypeOf(applyPredicate(mapEntries, new IdentityMap(), [])).next;

// Do not consult a supplied map's iterator or the iterator prototype at runtime.
function openIdentityIterator(map) {
  return applyPredicate(mapEntries, map, []);
}

function nextIdentityEntry(iterator) {
  return applyPredicate(mapIteratorNext, iterator, []);
}


// Build duplicate-detection sets without consulting array iterators or Set.add.
function countDistinctSecurityPaths(paths) {
  const seen = new IdentitySet();
  const length = paths.length;
  for (let index = 0; index < length; index++) {
    applyPredicate(setAdd, seen, [paths[index]]);
  }
  return applyPredicate(setSizeGetter, seen, []);
}

// Capture membership before any identity getters execute. The private map
// is never exposed to callbacks; freezing a Map alone would not freeze entries.
const MAX_IDENTITY_ENTRIES = 100_000;
function snapshotIdentityInventory(inventory) {
  const size = mapSize(inventory);
  if (size > MAX_IDENTITY_ENTRIES) {
    throw new Error('Test-tree identity inventory exceeds limit');
  }
  const snapshot = new IdentityMap();
  const iterator = openIdentityIterator(inventory);
  for (let index = 0; index < size; index++) {
    const step = nextIdentityEntry(iterator);
    if (step.done) throw new Error('Test-tree identity inventory changed');
    applyPredicate(mapSet, snapshot, [step.value[0], step.value[1]]);
  }
  if (!nextIdentityEntry(iterator).done || mapSize(snapshot) !== size) {
    throw new Error('Test-tree identity inventory changed');
  }
  return snapshot;
}

// Keep numeric values independent of caller-owned identity objects.
// Accessors remain supported; each field is resolved once per snapshot.
// Resolve all identity descriptors before any getter is invoked.
function captureIdentityDescriptor(identity, key) {
  if (!hasSafeMetadataPrototypeChain(identity)) {
    throw new Error('Unsafe metadata prototype chain');
  }
  for (let current = identity; current !== null; current = getMetadataPrototype(current)) {
    const descriptor = ownDescriptor(current, key);
    if (!descriptor) continue;
    if (hasOwnInventoryProperty(descriptor, 'value')) {
      return freezeSnapshot({ owner: current, accessor: false, value: descriptor.value,
        writable: descriptor.writable, enumerable: descriptor.enumerable,
        configurable: descriptor.configurable });
    }
    const getter = descriptor.get;
    const setter = descriptor.set;
    if ((getter !== undefined && !isDirectTypePredicate(getter)) ||
        (setter !== undefined && !isDirectTypePredicate(setter))) {
      throw new Error('Unsafe metadata accessor');
    }
    return freezeSnapshot({ owner: current, accessor: true, getter, setter,
      getterLineage: getter === undefined ? null : captureMetadataLineage(getter),
      setterLineage: setter === undefined ? null : captureMetadataLineage(setter),
      enumerable: descriptor.enumerable, configurable: descriptor.configurable });
  }
  return freezeSnapshot({ owner: null, accessor: false, value: undefined });
}

// Preserve every prototype reference, including intermediate objects and
// the terminal null boundary. No user-defined array methods are consulted.
function captureMetadataLineage(identity) {
  const lineage = [];
  let current = identity;
  for (let depth = 0; depth < MAX_METADATA_PROTOTYPE_DEPTH; depth++) {
    if (isInventoryProxy(current)) throw new Error('Unsafe metadata prototype chain');
    defineInventoryProperty(lineage, depth, {
      __proto__: null, value: current, enumerable: true, writable: false, configurable: false,
    });
    current = getMetadataPrototype(current);
    if (current === null) return freezeSnapshot(lineage);
  }
  throw new Error('Unsafe metadata prototype chain');
}

function sameMetadataLineage(identity, lineage) {
  let current = identity;
  for (let index = 0; index < lineage.length; index++) {
    if (current !== lineage[index] || isInventoryProxy(current)) return false;
    current = getMetadataPrototype(current);
  }
  return current === null;
}

function snapshotIdentityDescriptors(inventory, kind) {
  const descriptors = new IdentityMap();
  for (const iterator = openIdentityIterator(inventory);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const path = step.value[0];
    const identity = step.value[1];
    const diagnostic = kind === 'inode'
      ? 'Invalid test-tree inode identity'
      : 'Test-tree ' + kind + ' identity changed: ' + path;
    if (typeof path !== 'string' || path.length === 0 ||
        !identity || typeof identity !== 'object' ||
        !hasSafeMetadataPrototypeChain(identity)) {
      throw new Error(diagnostic);
    }
    applyPredicate(mapSet, descriptors, [path, freezeSnapshot({
      identity, diagnostic,
      lineage: captureMetadataLineage(identity),
      dev: captureIdentityDescriptor(identity, 'dev'),
      ino: captureIdentityDescriptor(identity, 'ino'),
    })]);
  }
  return descriptors;
}

function readIdentityDescriptor(identity, descriptor) {
  if (!hasSafeMetadataPrototypeChain(identity)) throw new Error('Unsafe metadata prototype chain');
  if (!descriptor.accessor) return descriptor.value;
  if (descriptor.getter === undefined) return undefined;
  if (!isDirectTypePredicate(descriptor.getter)) throw new Error('Unsafe metadata accessor');
  if (!sameMetadataLineage(descriptor.getter, descriptor.getterLineage)) {
    throw new Error('Test-tree identity descriptor changed: accessor lineage');
  }
  const value = applyPredicate(descriptor.getter, identity, []);
  if (!hasSafeMetadataPrototypeChain(identity)) throw new Error('Unsafe metadata prototype chain');
  return value;
}

// Reconcile descriptors without invoking their getters again.
function sameIdentityDescriptor(before, after) {
  if (before.owner !== after.owner || before.accessor !== after.accessor) return false;
  if (before.owner === null) return true;
  if (before.enumerable !== after.enumerable || before.configurable !== after.configurable) return false;
  return before.accessor
    ? before.getter === after.getter && before.setter === after.setter &&
      (before.getter === undefined || sameMetadataLineage(before.getter, before.getterLineage)) &&
      (before.setter === undefined || sameMetadataLineage(before.setter, before.setterLineage))
    : before.writable === after.writable && sameDescriptorValue(before.value, after.value);
}

function verifyIdentityDescriptors(descriptors) {
  for (const iterator = openIdentityIterator(descriptors);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const record = step.value[1];
    if (!sameMetadataLineage(record.identity, record.lineage)) {
      throw new Error('Test-tree identity descriptor changed: prototype lineage: ' + step.value[0]);
    }
    if (!sameIdentityDescriptor(record.dev, captureIdentityDescriptor(record.identity, 'dev')) ||
        !sameIdentityDescriptor(record.ino, captureIdentityDescriptor(record.identity, 'ino'))) {
      throw new Error('Test-tree identity descriptor changed: ' + step.value[0]);
    }
  }
}

function snapshotIdentityValues(descriptors) {
  const values = new IdentityMap();
  for (const iterator = openIdentityIterator(descriptors);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const path = step.value[0];
    const record = step.value[1];
    const dev = readIdentityDescriptor(record.identity, record.dev);
    const ino = readIdentityDescriptor(record.identity, record.ino);
    if (!isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
        dev < 0 || ino <= 0) throw new Error(record.diagnostic);
    applyPredicate(mapSet, values, [path, freezeSnapshot({ dev, ino })]);
  }
  return values;
}

function verifyIdentityInventoryMembership(inventory, snapshot) {
  if (mapSize(inventory) !== mapSize(snapshot)) {
    throw new Error('Test-tree identity inventory changed');
  }
  const iterator = openIdentityIterator(snapshot);
  for (let index = 0, size = mapSize(snapshot); index < size; index++) {
    const step = nextIdentityEntry(iterator);
    const key = step.value[0];
    if (!applyPredicate(mapHas, inventory, [key]) ||
        applyPredicate(mapGet, inventory, [key]) !== step.value[1]) {
      throw new Error('Test-tree identity inventory changed');
    }
  }
}

function mapSize(value) {
  return applyPredicate(mapSizeGetter, value, []);
}

function isIdentityMap(value) {
  try { mapSize(value); return true; } catch { return false; }
}

function isIdentitySet(value) {
  try { applyPredicate(setSizeGetter, value, []); return true; } catch { return false; }
}


export const TEST_TIMEOUT_MS = 90_000;

// Pin all tracked test, security-script, and workflow sources to HEAD.
// Git pathspec directories cover tracked descendants as well as direct files.
export const TEST_INTEGRITY_PATHS = freezeSnapshot([
  'tests',
  'scripts',
  'package.json',
  'package-lock.json',
  '.github/workflows',
]);

// Executable policy directories must not contain additional, untracked
// files (including ignored files). Git emits NUL-terminated names.
export const SECURITY_SOURCE_PATHS = freezeSnapshot([
  'scripts',
  '.github/workflows',
]);

export function verifyNoUntrackedSecuritySources(output) {
  if (typeof output !== 'string' || output.length !== 0) {
    throw new Error('Untracked security scripts or workflows are not approved');
  }
}


// Critical dependency inputs must never be aliases or special files.
export const DEPENDENCY_MANIFEST_PATHS = freezeSnapshot([
  'package.json',
  'package-lock.json',
]);

// Capture required type predicates before invoking either one.
// Shared reference snapshot; each caller retains its own required predicates.
// Resolve descriptors without implicit inherited property access. Recheck
// the chain around ordinary getters, retaining their original receiver.
function readCheckedMetadataProperty(metadata, key) {
  if (!hasSafeMetadataPrototypeChain(metadata)) {
    throw new Error('Unsafe metadata prototype chain');
  }
  let current = metadata;
  while (current !== null) {
    const descriptor = ownDescriptor(current, key);
    if (descriptor) {
      if (hasOwnInventoryProperty(descriptor, 'value')) return descriptor.value;
      const getter = descriptor.get;
      if (getter === undefined) return undefined;
      if (!isDirectTypePredicate(getter)) {
        throw new Error('Unsafe metadata accessor');
      }
      const value = applyPredicate(getter, metadata, []);
      if (!hasSafeMetadataPrototypeChain(metadata)) {
        throw new Error('Unsafe metadata prototype chain');
      }
      return value;
    }
    current = getMetadataPrototype(current);
  }
  return undefined;
}


function verifyPredicateLineages(directory, file, symbolic, lineages) {
  if ((directory !== undefined && !sameMetadataLineage(directory, lineages.directory)) ||
      (file !== undefined && !sameMetadataLineage(file, lineages.file)) ||
      (symbolic !== undefined && !sameMetadataLineage(symbolic, lineages.symbolic))) {
    throw new Error('Test-tree predicate prototype lineage changed');
  }
}

function invokeCheckedTypePredicate(predicate, metadata) {
  if (!hasSafeMetadataPrototypeChain(metadata) || !isDirectTypePredicate(predicate)) {
    throw new Error('Unsafe metadata prototype chain');
  }
  const value = applyPredicate(predicate, metadata, []);
  if (!hasSafeMetadataPrototypeChain(metadata)) {
    throw new Error('Unsafe metadata prototype chain');
  }
  return value;
}

function verifyTypePredicateDescriptors(metadata, descriptors) {
  if (descriptors.numeric !== null) verifyNumericDescriptors(metadata, descriptors.numeric);
  if (!sameMetadataLineage(metadata, descriptors.receiverLineage)) {
    throw new Error('Test-tree predicate descriptor changed: receiver prototype lineage');
  }
  if (!sameIdentityDescriptor(descriptors.directory, captureIdentityDescriptor(metadata, 'isDirectory')) ||
      !sameIdentityDescriptor(descriptors.file, captureIdentityDescriptor(metadata, 'isFile')) ||
      !sameIdentityDescriptor(descriptors.symbolic, captureIdentityDescriptor(metadata, 'isSymbolicLink'))) {
    throw new Error('Test-tree predicate descriptor changed');
  }
}

function snapshotTypePredicates(metadata, numeric = null, boundary = null) {
  const descriptors = freezeSnapshot({
    receiverLineage: captureMetadataLineage(metadata),
    numeric,
    directory: captureIdentityDescriptor(metadata, 'isDirectory'),
    file: captureIdentityDescriptor(metadata, 'isFile'),
    symbolic: captureIdentityDescriptor(metadata, 'isSymbolicLink'),
  });
  // Data predicates are known before any getter runs. Accessor results
  // become known only when their original getter returns.
  const capture = value => isDirectTypePredicate(value) ? captureMetadataLineage(value) : null;
  let isDirectory = descriptors.directory.accessor ? undefined : descriptors.directory.value;
  let isFile = descriptors.file.accessor ? undefined : descriptors.file.value;
  let isSymbolicLink = descriptors.symbolic.accessor ? undefined : descriptors.symbolic.value;
  let directory = capture(isDirectory);
  let file = capture(isFile);
  let symbolic = capture(isSymbolicLink);
  const reconcile = () => {
    verifyTypePredicateDescriptors(metadata, descriptors);
    if ((directory === null && isDirectTypePredicate(isDirectory)) ||
        (file === null && isDirectTypePredicate(isFile)) ||
        (symbolic === null && isDirectTypePredicate(isSymbolicLink)) ||
        (directory !== null && !sameMetadataLineage(isDirectory, directory)) ||
        (file !== null && !sameMetadataLineage(isFile, file)) ||
        (symbolic !== null && !sameMetadataLineage(isSymbolicLink, symbolic))) {
      throw new Error('Test-tree predicate prototype lineage changed');
    }
  };
  if (descriptors.directory.accessor) {
    isDirectory = readIdentityDescriptor(metadata, descriptors.directory);
    directory = capture(isDirectory);
    reconcile();
    if (boundary !== null) boundary();
  }
  if (descriptors.file.accessor) {
    isFile = readIdentityDescriptor(metadata, descriptors.file);
    file = capture(isFile);
    reconcile();
    if (boundary !== null) boundary();
  }
  if (descriptors.symbolic.accessor) {
    isSymbolicLink = readIdentityDescriptor(metadata, descriptors.symbolic);
    symbolic = capture(isSymbolicLink);
    reconcile();
    if (boundary !== null) boundary();
  }
  reconcile();
  return freezeSnapshot({ isDirectory, isFile, isSymbolicLink, descriptors,
    lineages: freezeSnapshot({ directory, file, symbolic }) });
}

function isDirectTypePredicate(predicate) {
  return typeof predicate === 'function' && hasSafeMetadataPrototypeChain(predicate);
}

function isOptionalTypePredicate(predicate) {
  return predicate === undefined || isDirectTypePredicate(predicate);
}

// Keep the original extraction context intact across every invocation boundary.
function verifyPredicateTransaction(metadata, context) {
  verifyPredicateLineages(context.isDirectory, context.isFile, context.isSymbolicLink, context.lineages);
  verifyTypePredicateDescriptors(metadata, context.descriptors);
}

function invokePredicateTransaction(metadata, context, predicate) {
  verifyPredicateTransaction(metadata, context);
  const result = invokeCheckedTypePredicate(predicate, metadata);
  verifyPredicateTransaction(metadata, context);
  return result;
}

// Numeric identity capture shares the original predicate transaction.
function verifyNumericDescriptors(metadata, numeric) {
  if ((numeric.dev !== null && !sameIdentityDescriptor(numeric.dev, captureIdentityDescriptor(metadata, 'dev'))) ||
      (numeric.ino !== null && !sameIdentityDescriptor(numeric.ino, captureIdentityDescriptor(metadata, 'ino'))) ||
      (numeric.nlink !== null &&
       !sameIdentityDescriptor(numeric.nlink, captureIdentityDescriptor(metadata, 'nlink')))) {
    throw new Error('Test-tree numeric metadata descriptor changed');
  }
}

// Type-only preflight requires link count, not device/inode metadata.
function classifyLinkedFile(metadata, strictType = false) {
  if (!metadata || typeof metadata !== 'object' || !hasSafeMetadataPrototypeChain(metadata)) {
    if (strictType) requireScannerTypeResult('invalid');
    return 'invalid';
  }
  const numeric = freezeSnapshot({
    dev: null, ino: null, nlink: captureIdentityDescriptor(metadata, 'nlink'),
  });
  let nlink;
  const result = classifyStatPredicates(metadata, 'file', numeric, context => {
    nlink = readIdentityDescriptor(metadata, numeric.nlink);
    verifyPredicateTransaction(metadata, context);
  });
  if (strictType) requireScannerTypeResult(result);
  return result === 'accepted' && nlink !== 1 ? 'link-count' : result;
}

function requireScannerTypeResult(result) {
  if (result === 'invalid') throw new Error('Invalid test-tree filesystem type metadata');
  if (result === 'contradictory') throw new Error('Contradictory test-tree filesystem type metadata');
}

function captureStatIdentity(metadata, kind, strictType = false) {
  if (!metadata || typeof metadata !== 'object' || !hasSafeMetadataPrototypeChain(metadata)) {
    if (strictType) requireScannerTypeResult('invalid');
    return null;
  }
  const numeric = freezeSnapshot({
    dev: captureIdentityDescriptor(metadata, 'dev'),
    ino: captureIdentityDescriptor(metadata, 'ino'),
    nlink: kind === 'file' ? captureIdentityDescriptor(metadata, 'nlink') : null,
  });
  let identity = null;
  const result = classifyStatPredicates(metadata, kind, numeric, context => {
    const reconcile = () => verifyPredicateTransaction(metadata, context);
    const dev = readIdentityDescriptor(metadata, numeric.dev);
    reconcile();
    const ino = readIdentityDescriptor(metadata, numeric.ino);
    reconcile();
    const nlink = numeric.nlink === null ? undefined : readIdentityDescriptor(metadata, numeric.nlink);
    reconcile();
    identity = freezeSnapshot({ dev, ino, nlink });
  });
  if (strictType) requireScannerTypeResult(result);
  return result === 'accepted' ? identity : null;
}

function classifyStatPredicates(metadata, kind, numeric = null, complete = null) {
  if (!metadata || typeof metadata !== 'object' || !hasSafeMetadataPrototypeChain(metadata) ||
      (kind !== 'file' && kind !== 'directory')) return 'invalid';
  const context = snapshotTypePredicates(metadata, numeric);
  const { isDirectory, isFile, isSymbolicLink: symbolic } = context;
  const predicate = kind === 'file' ? isFile : isDirectory;
  const opposite = kind === 'file' ? isDirectory : isFile;
  if (!isDirectTypePredicate(predicate) || !isDirectTypePredicate(symbolic) ||
      !isOptionalTypePredicate(opposite)) return 'invalid';
  const ordinary = invokePredicateTransaction(metadata, context, predicate);
  const linked = invokePredicateTransaction(metadata, context, symbolic);
  if (typeof ordinary !== 'boolean' || typeof linked !== 'boolean') return 'invalid';
  if (opposite !== undefined) {
    const otherKind = invokePredicateTransaction(metadata, context, opposite);
    if (typeof otherKind !== 'boolean' || (ordinary && otherKind)) return 'contradictory';
  }
  if (ordinary && !linked) {
    if (complete !== null) complete(context);
    return 'accepted';
  }
  return 'rejected';
}

function validatePinnedStatPredicates(metadata, kind) {
  return classifyStatPredicates(metadata, kind) === 'accepted';
}

export function validateDependencyManifestTypes(inspect) {
  for (let index = 0, length = DEPENDENCY_MANIFEST_PATHS.length; index < length; index++) {
    const path = DEPENDENCY_MANIFEST_PATHS[index];
    const metadata = inspect(path);
    if (classifyLinkedFile(metadata) !== 'accepted') {
      throw new Error('Dependency manifest is not a singly linked regular file: ' + path);
    }
  }
}

// Preserve the filesystem identities of the dependency manifests.
export function captureDependencyManifestIdentities(inspect) {
  const identities = new IdentityMap();
  for (let index = 0, length = DEPENDENCY_MANIFEST_PATHS.length; index < length; index++) {
    const path = DEPENDENCY_MANIFEST_PATHS[index];
    const stat = inspect(path);
    const identity = captureStatIdentity(stat, 'file');
    if (identity === null) {
      throw new Error('Cannot pin dependency manifest identity: ' + path);
    }
    const { dev, ino, nlink } = identity;
    if (nlink !== 1 || !isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
        dev < 0 || ino <= 0) {
      throw new Error('Cannot pin dependency manifest identity: ' + path);
    }
    applyPredicate(mapSet, identities, [path, freezeSnapshot({ dev, ino })]);
  }
  return identities;
}

// Keep baseline preparation and reconciliation identical across verification routes.
// Bound aggregate record checks, not just individual inventory size.
const MAX_BASELINE_RECORD_CHECKS = 2_000_000;
// Only main's unexposed copies qualify. Object.freeze(Map) is not sufficient.
const privateRunnerBaselines = new WeakSet();
const privateNativeScanEvidence = new WeakSet();
const privateExternalScanEvidence = new WeakSet();
const privateScanTransactions = new WeakMap();
const privateScanMembership = new WeakMap();
const privateScanIdentities = new WeakMap();
const scanTransactionGet = WeakMap.prototype.get;
const scanTransactionSet = WeakMap.prototype.set;
const privatePendingScanTransactions = new WeakSet();
const scanTransactionDelete = WeakSet.prototype.delete;
const privateBaselineAdd = WeakSet.prototype.add;
const privateBaselineHas = WeakSet.prototype.has;
function sealRunnerBaseline(identities) {
  const snapshot = snapshotIdentityInventory(identities);
  const descriptors = snapshotIdentityDescriptors(snapshot, 'reference');
  const values = snapshotIdentityValues(descriptors);
  verifyIdentityDescriptors(descriptors);
  verifyIdentityInventoryMembership(identities, snapshot);
  const sealed = new IdentityMap();
  for (const iterator = openIdentityIterator(values);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const value = step.value[1];
    applyPredicate(mapSet, sealed, [step.value[0], freezeSnapshot({
      __proto__: null, dev: value.dev, ino: value.ino,
    })]);
  }
  applyPredicate(privateBaselineAdd, privateRunnerBaselines, [sealed]);
  return sealed;
}

function prepareExpectedIdentityBaseline(identities) {
  if (applyPredicate(privateBaselineHas, privateRunnerBaselines, [identities])) {
    return freezeSnapshot({ privateRunner: true, values: identities });
  }
  const size = mapSize(identities);
  if ((size + 1) * (2 * size + 2) > MAX_BASELINE_RECORD_CHECKS) {
    throw new Error('Expected identity baseline reconciliation budget exceeded');
  }
  const membership = snapshotIdentityInventory(identities);
  const descriptors = snapshotIdentityDescriptors(membership, 'reference');
  const values = snapshotIdentityValues(descriptors);
  const context = freezeSnapshot({ identities, membership, descriptors, values, budget: { remaining: MAX_BASELINE_RECORD_CHECKS } });
  reconcileExpectedIdentityBaseline(context);
  return context;
}

function reconcileExpectedIdentityBaseline(context) {
  if (hasOwnInventoryProperty(context, 'privateRunner') && context.privateRunner === true) return;
  const cost = mapSize(context.membership) + 1;
  if (context.budget.remaining < cost) {
    throw new Error('Expected identity baseline reconciliation budget exceeded');
  }
  context.budget.remaining -= cost;
  verifyIdentityDescriptors(context.descriptors);
  verifyIdentityInventoryMembership(context.identities, context.membership);
}

export function verifyDependencyManifestIdentities(inspect, identities) {
  if (!(isIdentityMap(identities)) ||
      mapSize(identities) !== DEPENDENCY_MANIFEST_PATHS.length) {
    throw new Error('Dependency manifest identity inventory changed');
  }
  const baseline = prepareExpectedIdentityBaseline(identities);
  for (let index = 0, length = DEPENDENCY_MANIFEST_PATHS.length; index < length; index++) {
    const path = DEPENDENCY_MANIFEST_PATHS[index];
    const expected = applyPredicate(mapGet, baseline.values, [path]);
    const stat = inspect(path);
    reconcileExpectedIdentityBaseline(baseline);
    const identity = captureStatIdentity(stat, 'file');
    reconcileExpectedIdentityBaseline(baseline);
    if (!expected || identity === null) {
      throw new Error('Dependency manifest identity changed: ' + path);
    }
    const { dev, ino, nlink } = identity;
    const expectedDev = expected.dev;
    const expectedIno = expected.ino;
    if (nlink !== 1 || !isSafeIdentityInteger(expectedDev) || !isSafeIdentityInteger(expectedIno) ||
        expectedDev < 0 || expectedIno <= 0 ||
        dev !== expectedDev || ino !== expectedIno) {
      throw new Error('Dependency manifest identity changed: ' + path);
    }
  }
  reconcileExpectedIdentityBaseline(baseline);
}

// Ensure tracked executable/policy files are ordinary, singly linked files.
// Parent directories are validated without following symlinks.
function snapshotSecurityPaths(paths) {
  if (isInventoryProxy(paths) || !isInventoryArray(paths)) {
    throw new Error('Tracked security source inventory unavailable');
  }
  const length = paths.length;
  if (!isSafeIdentityInteger(length) || length < 1 || length > MAX_SECURITY_PATHS) {
    throw new Error('Tracked security source inventory unavailable');
  }
  const snapshot = [];
  let remaining = MAX_INVENTORY_CODE_UNITS;
  for (let index = 0; index < length; index++) {
    const descriptor = ownDescriptor(paths, index);
    if (!descriptor || !hasOwnInventoryProperty(descriptor, 'value') ||
        typeof descriptor.value !== 'string' || descriptor.value.length > 4095 ||
        descriptor.value.length > remaining) {
      throw new Error('Tracked security source inventory unavailable');
    }
    remaining -= descriptor.value.length;
    defineInventoryProperty(snapshot, index, {
      __proto__: null,
      value: descriptor.value, enumerable: true, writable: false, configurable: false,
    });
  }
  return freezeSnapshot(snapshot);
}

export function validateSecuritySourceTypes(paths, inspect) {
  validateSecuritySourceSnapshot(snapshotSecurityPaths(paths), inspect);
}

function validateSecuritySourceSnapshot(paths, inspect, reconcile = null) {
  for (let index = 0, length = paths.length; index < length; index++) {
    const path = paths[index];
    if (!SECURITY_SOURCE_PATHS.some((root) => path.startsWith(root + '/')) ||
        path.split('/').some((part) => part === '' || part === '.' || part === '..')) {
      throw new Error('Invalid tracked security source path');
    }
    const parts = path.split('/');
    for (let i = 1; i < parts.length; i++) {
      const parent = inspect(parts.slice(0, i).join('/'));
      if (reconcile !== null) reconcile();
      if (!validatePinnedStatPredicates(parent, 'directory')) {
        throw new Error('Security source parent is not a regular directory');
      }
      if (reconcile !== null) reconcile();
    }
    const file = inspect(path);
    if (reconcile !== null) reconcile();
    if (classifyLinkedFile(file) !== 'accepted') {
      throw new Error('Tracked security source is not a singly linked regular file');
    }
    if (reconcile !== null) reconcile();
  }
}

// Keep parent policy directories anchored to the same filesystem inodes.
export const SECURITY_DIRECTORY_PATHS = freezeSnapshot([
  'scripts',
  '.github',
  '.github/workflows',
]);

export function captureSecurityDirectoryIdentities(inspect) {
  const identities = new IdentityMap();
  for (let index = 0, length = SECURITY_DIRECTORY_PATHS.length; index < length; index++) {
    const path = SECURITY_DIRECTORY_PATHS[index];
    const stat = inspect(path);
    const identity = captureStatIdentity(stat, 'directory');
    if (identity === null) {
      throw new Error('Cannot pin security directory identity: ' + path);
    }
    const { dev, ino } = identity;
    if (!isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
        dev < 0 || ino <= 0) {
      throw new Error('Cannot pin security directory identity: ' + path);
    }
    applyPredicate(mapSet, identities, [path, freezeSnapshot({ dev, ino })]);
  }
  return identities;
}

export function verifySecurityDirectoryIdentities(inspect, identities) {
  if (!(isIdentityMap(identities)) ||
      mapSize(identities) !== SECURITY_DIRECTORY_PATHS.length) {
    throw new Error('Security directory identity inventory changed');
  }
  const baseline = prepareExpectedIdentityBaseline(identities);
  for (let index = 0, length = SECURITY_DIRECTORY_PATHS.length; index < length; index++) {
    const path = SECURITY_DIRECTORY_PATHS[index];
    const expected = applyPredicate(mapGet, baseline.values, [path]);
    const stat = inspect(path);
    reconcileExpectedIdentityBaseline(baseline);
    const identity = captureStatIdentity(stat, 'directory');
    reconcileExpectedIdentityBaseline(baseline);
    if (!expected || identity === null) {
      throw new Error('Security directory identity changed: ' + path);
    }
    const { dev, ino } = identity;
    const expectedDev = expected.dev;
    const expectedIno = expected.ino;
    if (!isSafeIdentityInteger(expectedDev) || !isSafeIdentityInteger(expectedIno) ||
        expectedDev < 0 || expectedIno <= 0 ||
        dev !== expectedDev || ino !== expectedIno) {
      throw new Error('Security directory identity changed: ' + path);
    }
  }
  reconcileExpectedIdentityBaseline(baseline);
}

// Device/inode pins detect same-content replacements of tracked policy files.
export function captureSecuritySourceIdentities(paths, inspect) {
  paths = snapshotSecurityPaths(paths);
  validateSecuritySourceSnapshot(paths, inspect);
  if (countDistinctSecurityPaths(paths) !== paths.length) {
    throw new Error('Tracked security source identity inventory has duplicates');
  }
  const identities = new IdentityMap();
  for (let index = 0, length = paths.length; index < length; index++) {
    const path = paths[index];
    const stat = inspect(path);
    const identity = captureStatIdentity(stat, 'file');
    if (identity === null) {
      throw new Error('Cannot pin tracked security source identity: ' + path);
    }
    const { dev, ino, nlink } = identity;
    if (nlink !== 1 || !isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
        dev < 0 || ino <= 0) {
      throw new Error('Cannot pin tracked security source identity: ' + path);
    }
    applyPredicate(mapSet, identities, [path, freezeSnapshot({ dev, ino })]);
  }
  return identities;
}

export function verifySecuritySourceIdentities(paths, inspect, identities) {
  paths = snapshotSecurityPaths(paths);
  if (!(isIdentityMap(identities)) || mapSize(identities) !== paths.length ||
      countDistinctSecurityPaths(paths) !== paths.length) {
    throw new Error('Tracked security source identity inventory changed');
  }
  const baseline = prepareExpectedIdentityBaseline(identities);
  validateSecuritySourceSnapshot(paths, inspect, () => reconcileExpectedIdentityBaseline(baseline));
  reconcileExpectedIdentityBaseline(baseline);
  for (let index = 0, length = paths.length; index < length; index++) {
    const path = paths[index];
    const original = applyPredicate(mapGet, baseline.values, [path]);
    const stat = inspect(path);
    reconcileExpectedIdentityBaseline(baseline);
    const identity = captureStatIdentity(stat, 'file');
    reconcileExpectedIdentityBaseline(baseline);
    if (!original || identity === null) {
      throw new Error('Tracked security source identity changed: ' + path);
    }
    const { dev, ino, nlink } = identity;
    const expectedDev = original.dev;
    const expectedIno = original.ino;
    if (nlink !== 1 || !isSafeIdentityInteger(expectedDev) || !isSafeIdentityInteger(expectedIno) ||
        expectedDev < 0 || expectedIno <= 0 ||
        dev !== expectedDev || ino !== expectedIno) {
      throw new Error('Tracked security source identity changed: ' + path);
    }
  }
  reconcileExpectedIdentityBaseline(baseline);
}

function readTrackedSecurityPaths() {
  const output = execFileSync('git',
    ['ls-files', '--cached', '-z', '--', ...SECURITY_SOURCE_PATHS], {
      cwd: process.cwd(),
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  return output.split('\0').filter(Boolean);
}

function checkTrackedSecuritySourceTypes(pinned = null) {
  const paths = readTrackedSecurityPaths();
  const inspect = (path) => lstatSync(resolve(path));
  if (pinned) {
    verifySecuritySourceIdentities(paths, inspect, pinned);
  } else {
    validateSecuritySourceTypes(paths, inspect);
  }
}

// Read only own data slots; never execute caller-controlled accessors or iterators.
const MAX_INVENTORY_CODE_UNITS = 4_000_000;
const MAX_EXECUTION_NAME_CODE_UNITS = 1_000_000;

function snapshotPlanArray(values, limit, errorMessage, maxStringLength = null) {
  if (isInventoryProxy(values) || !isInventoryArray(values) || values.length > limit) {
    throw new Error(errorMessage);
  }
  const snapshot = [];
  let remaining = MAX_INVENTORY_CODE_UNITS;
  for (let index = 0; index < values.length; index++) {
    const descriptor = ownDescriptor(values, index);
    if (!descriptor || !hasOwnInventoryProperty(descriptor, 'value')) throw new Error(errorMessage);
    if (maxStringLength !== null) {
      const value = descriptor.value;
      if (typeof value !== 'string' || value.length > maxStringLength || value.length > remaining) {
        throw new Error(errorMessage);
      }
      remaining -= value.length;
    }
    defineInventoryProperty(snapshot, index, {
      __proto__: null, value: descriptor.value, enumerable: true, writable: false, configurable: false,
    });
  }
  return freezeSnapshot(snapshot);
}

function snapshotPlanStrings(values, limit, errorMessage, maxStringLength = 4095) {
  return snapshotPlanArray(values, limit, errorMessage, maxStringLength);
}

function canonicalTestArguments(name) {
  return freezeSnapshot(isTypeScriptExecutionName(name)
    ? ['--import', 'tsx', '--test', 'tests/' + name]
    : ['--test', 'tests/' + name]);
}

// Metadata-only consumers accept name records, but never execute their accessors.
function snapshotMandatoryTestNames(planned) {
  const errorMessage = 'Mandatory test file identity inventory is invalid';
  const records = snapshotPlanArray(planned, 10000, errorMessage);
  const names = [];
  const seen = new IdentitySet();
  let remaining = MAX_EXECUTION_NAME_CODE_UNITS;
  for (let index = 0; index < records.length; index++) {
    const record = records[index];
    if (!record || typeof record !== 'object' || isInventoryProxy(record)) throw new Error(errorMessage);
    const slot = ownDescriptor(record, 'name');
    if (!slot || !hasOwnInventoryProperty(slot, 'value') || typeof slot.value !== 'string' || slot.value.length > 255 ||
        !hasExecutionTestSuffix(slot.value)) throw new Error(errorMessage);
    if (slot.value.length > remaining) throw new Error(errorMessage);
    remaining -= slot.value.length;
    validateTestTreeEntryName(slot.value, seen);
    defineInventoryProperty(names, index, {
      __proto__: null, value: slot.value, enumerable: true, writable: false, configurable: false,
    });
  }
  return freezeSnapshot(names);
}

function snapshotExecutionPlan(planned) {
  const errorMessage = 'Mandatory test inventory changed during execution';
  const records = snapshotPlanArray(planned, 10000, errorMessage);
  const snapshot = [];
  const seen = new IdentitySet();
  let remaining = MAX_EXECUTION_NAME_CODE_UNITS;
  for (let index = 0; index < records.length; index++) {
    const record = records[index];
    if (!record || typeof record !== 'object' || isInventoryProxy(record)) throw new Error(errorMessage);
    const nameSlot = ownDescriptor(record, 'name');
    const argsSlot = ownDescriptor(record, 'args');
    if (!nameSlot || !argsSlot || !hasOwnInventoryProperty(nameSlot, 'value') ||
        !hasOwnInventoryProperty(argsSlot, 'value') || typeof nameSlot.value !== 'string' || nameSlot.value.length > 255 ||
        !hasExecutionTestSuffix(nameSlot.value)) throw new Error(errorMessage);
    const name = nameSlot.value;
    if (name.length > remaining) throw new Error(errorMessage);
    remaining -= name.length;
    validateTestTreeEntryName(name, seen);
    const args = snapshotPlanStrings(argsSlot.value, 4, errorMessage, 261);
    const canonical = canonicalTestArguments(name);
    if (args.length !== canonical.length) throw new Error(errorMessage);
    for (let arg = 0; arg < canonical.length; arg++) {
      if (args[arg] !== canonical[arg]) throw new Error(errorMessage);
    }
    defineInventoryProperty(snapshot, index, {
      __proto__: null, enumerable: true, writable: false, configurable: false,
      value: freezeSnapshot({ name, args: canonical }),
    });
  }
  return freezeSnapshot(snapshot);
}

export function planTestFiles(filenames) {
  const inventory = snapshotPlanStrings(filenames, 10000, 'Test filename inventory is unavailable', 255);
  const names = [];
  const seen = new IdentitySet();
  let js = false;
  let ts = false;
  let remaining = MAX_EXECUTION_NAME_CODE_UNITS;
  for (let index = 0; index < inventory.length; index++) {
    const name = inventory[index];
    if (!hasExecutionTestSuffix(name)) continue;
    if (name.length > remaining) throw new Error('Test filename inventory is unavailable');
    remaining -= name.length;
    validateTestTreeEntryName(name, seen);
    if (isTypeScriptExecutionName(name)) ts = true;
    else js = true;
    appendExecutionValue(names, name);
  }
  if (!js || !ts) throw new Error('Both JS and TS test suites must be present');
  applyPredicate(sortExecutionNames, names, []);
  const planned = [];
  for (let index = 0; index < names.length; index++) {
    const name = names[index];
    appendExecutionValue(planned, freezeSnapshot({ name, args: canonicalTestArguments(name) }));
  }
  return freezeSnapshot(planned);
}

// Only Git-indexed test files may run. The index and disk must agree
// exactly, preventing untracked injections and silently missing tracked tests.
export function validateTrackedTestInventory(planned, trackedPaths) {
  trackedPaths = snapshotPlanStrings(trackedPaths, 100000, 'Tracked test inventory is unavailable');
  planned = snapshotExecutionPlan(planned);
  const expected = [];
  for (let index = 0; index < trackedPaths.length; index++) {
    const path = trackedPaths[index];
    if (!applyPredicate(executionStringStartsWith, path, ['tests/'])) continue;
    const name = applyPredicate(executionStringSlice, path, [6]);
    if (applyPredicate(executionStringIncludes, name, ['/']) && hasExecutionTestSuffix(name)) {
      throw new Error('Nested tracked test files are not approved');
    }
    if (applyPredicate(executionRegExpExec, executionTrackedPattern, [path]) !== null) {
      appendExecutionValue(expected, name);
    }
  }
  const actual = [];
  for (let index = 0; index < planned.length; index++) appendExecutionValue(actual, planned[index].name);
  applyPredicate(sortExecutionNames, actual, []);
  applyPredicate(sortExecutionNames, expected, []);
  if (expected.length === 0 || actual.length !== expected.length) {
    throw new Error('Test files differ from tracked Git inventory');
  }
  for (let index = 0; index < expected.length; index++) {
    if (actual[index] !== expected[index]) throw new Error('Test files differ from tracked Git inventory');
  }
}

// Recheck the originally planned suite at each test boundary.
export function validateTestInventorySnapshot(planned, filenames, trackedPaths) {
  const expected = snapshotExecutionPlan(planned);
  const current = planTestFiles(filenames);
  if (current.length !== expected.length) throw new Error('Mandatory test inventory changed during execution');
  for (let index = 0; index < current.length; index++) {
    if (current[index].name !== expected[index].name) throw new Error('Mandatory test inventory changed during execution');
  }
  validateTrackedTestInventory(expected, trackedPaths);
}

function readTrackedTestPaths() {
  const result = execFileSync('git',
    ['ls-files', '--cached', '-z', '--', 'tests'], {
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  return result.split('\0').filter(Boolean);
}

// Pin the real device and inode of every scanned test directory.
export function recordTestTreeDirectoryIdentity(identities, path, metadata) {
  if (!(isIdentityMap(identities)) || typeof path !== 'string' ||
      applyPredicate(mapHas, identities, [path])) {
    throw new Error('Cannot pin test-tree directory identity: ' + path);
  }
  const identity = captureStatIdentity(metadata, 'directory');
  recordCapturedTestTreeDirectoryIdentity(identities, path, identity);
}

function recordCapturedTestTreeDirectoryIdentity(identities, path, identity) {
  if (!isIdentityMap(identities) || typeof path !== 'string') {
    throw new Error('Cannot pin test-tree directory identity: ' + path);
  }
  if (identity === null || applyPredicate(mapHas, identities, [path])) {
    throw new Error('Cannot pin test-tree directory identity: ' + path);
  }
  const { dev, ino } = identity;
  if (!isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
      dev < 0 || ino <= 0) {
    throw new Error('Cannot pin test-tree directory identity: ' + path);
  }
  applyPredicate(mapSet, identities, [path, freezeSnapshot({ dev, ino })]);
}

export function verifyTestTreeDirectoryIdentities(expected, observed) {
  if (!(isIdentityMap(expected)) || !(isIdentityMap(observed)) ||
      mapSize(expected) === 0 || mapSize(expected) !== mapSize(observed)) {
    throw new Error('Test-tree directory identity inventory changed');
  }
  const expectedSnapshot = snapshotIdentityInventory(expected);
  const observedSnapshot = snapshotIdentityInventory(observed);
  const expectedDescriptors = snapshotIdentityDescriptors(expectedSnapshot, 'directory');
  const observedDescriptors = snapshotIdentityDescriptors(observedSnapshot, 'directory');
  const expectedValues = snapshotIdentityValues(expectedDescriptors);
  const observedValues = snapshotIdentityValues(observedDescriptors);
  for (const iterator = openIdentityIterator(expectedValues);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const path = step.value[0];
    const original = step.value[1];
    const current = applyPredicate(mapGet, observedValues, [path]);
    if (!current || !original) {
      throw new Error('Test-tree directory identity changed: ' + path);
    }
    if (current.dev !== original.dev || current.ino !== original.ino) {
      throw new Error('Test-tree directory identity changed: ' + path);
    }
  }
  verifyIdentityInventoryMembership(expected, expectedSnapshot);
  verifyIdentityInventoryMembership(observed, observedSnapshot);
  verifyIdentityDescriptors(expectedDescriptors);
  verifyIdentityDescriptors(observedDescriptors);
}

// Keep ordinary fixture files anchored to the initial test-tree inventory.
export function recordTestTreeFileIdentity(identities, path, metadata) {
  if (!(isIdentityMap(identities)) || typeof path !== 'string' ||
      applyPredicate(mapHas, identities, [path])) {
    throw new Error('Cannot pin test-tree file identity: ' + path);
  }
  const identity = captureStatIdentity(metadata, 'file');
  recordCapturedTestTreeFileIdentity(identities, path, identity);
}

function recordCapturedTestTreeFileIdentity(identities, path, identity) {
  if (!isIdentityMap(identities) || typeof path !== 'string') {
    throw new Error('Cannot pin test-tree file identity: ' + path);
  }
  if (identity === null || applyPredicate(mapHas, identities, [path])) {
    throw new Error('Cannot pin test-tree file identity: ' + path);
  }
  const { dev, ino, nlink } = identity;
  if (nlink !== 1 || !isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
      dev < 0 || ino <= 0) {
    throw new Error('Cannot pin test-tree file identity: ' + path);
  }
  applyPredicate(mapSet, identities, [path, freezeSnapshot({ dev, ino })]);
}

export function verifyTestTreeFileIdentities(expected, observed) {
  if (!(isIdentityMap(expected)) || !(isIdentityMap(observed)) ||
      mapSize(expected) === 0 || mapSize(expected) !== mapSize(observed)) {
    throw new Error('Test-tree file identity inventory changed');
  }
  const expectedSnapshot = snapshotIdentityInventory(expected);
  const observedSnapshot = snapshotIdentityInventory(observed);
  const expectedDescriptors = snapshotIdentityDescriptors(expectedSnapshot, 'file');
  const observedDescriptors = snapshotIdentityDescriptors(observedSnapshot, 'file');
  const expectedValues = snapshotIdentityValues(expectedDescriptors);
  const observedValues = snapshotIdentityValues(observedDescriptors);
  for (const iterator = openIdentityIterator(expectedValues);;) {
    const step = nextIdentityEntry(iterator);
    if (step.done) break;
    const path = step.value[0];
    const original = step.value[1];
    const current = applyPredicate(mapGet, observedValues, [path]);
    if (!current || !original) {
      throw new Error('Test-tree file identity changed: ' + path);
    }
    if (current.dev !== original.dev || current.ino !== original.ino) {
      throw new Error('Test-tree file identity changed: ' + path);
    }
  }
  verifyIdentityInventoryMembership(expected, expectedSnapshot);
  verifyIdentityInventoryMembership(observed, observedSnapshot);
  verifyIdentityDescriptors(expectedDescriptors);
  verifyIdentityDescriptors(observedDescriptors);
}

// Refuse filesystem identity aliases between distinct test-tree paths.
export function verifyUniqueTestTreeInodes(directories, files) {
  if (!(isIdentityMap(directories)) || !(isIdentityMap(files)) ||
      mapSize(directories) === 0) {
    throw new Error('Invalid test-tree identity inventory');
  }
  const directorySnapshot = snapshotIdentityInventory(directories);
  const fileSnapshot = snapshotIdentityInventory(files);
  const directoryDescriptors = snapshotIdentityDescriptors(directorySnapshot, 'inode');
  const fileDescriptors = snapshotIdentityDescriptors(fileSnapshot, 'inode');
  const directoryValues = snapshotIdentityValues(directoryDescriptors);
  const fileValues = snapshotIdentityValues(fileDescriptors);
  const seen = new IdentityMap();
  for (let inventoryIndex = 0; inventoryIndex < 2; inventoryIndex++) {
    const kind = inventoryIndex === 0 ? 'directory' : 'file';
    const inventory = inventoryIndex === 0 ? directoryValues : fileValues;
    for (const iterator = openIdentityIterator(inventory);;) {
      const step = nextIdentityEntry(iterator);
      if (step.done) break;
      const path = step.value[0];
      const identity = step.value[1];
      const key = identity.dev + ':' + identity.ino;
      const previous = applyPredicate(mapGet, seen, [key]);
      if (previous) {
        throw new Error('Test-tree inode alias: ' + previous + ' and ' + kind + ':' + path);
      }
      applyPredicate(mapSet, seen, [key, kind + ':' + path]);
    }
  }
  verifyIdentityInventoryMembership(directories, directorySnapshot);
  verifyIdentityInventoryMembership(files, fileSnapshot);
  verifyIdentityDescriptors(directoryDescriptors);
  verifyIdentityDescriptors(fileDescriptors);
}

function checkTestInventory(
  planned, pinnedIdentities = null, pinnedRoot = null,
  pinnedDirectories = null, pinnedFiles = null
) {
  const testRootMetadata = lstatSync(resolve('tests'));
  validateTestDirectory(testRootMetadata);
  if (pinnedRoot) verifyTestRootIdentity(testRootMetadata, pinnedRoot);
  validateTestInventorySnapshot(planned, readdirSync(resolve('tests')),
    readTrackedTestPaths());
  validateTestFileTypes(planned, (name) => lstatSync(resolve('tests', name)));
  const scannedDirectories = new IdentityMap();
  const scannedFiles = new IdentityMap();
  const transaction = createScanResourceTransaction();
  const scanRoot = resolve('tests');
  const evidence = executeScanResourceTransaction(transaction, scanRoot, readPrivateScannerEntries, lstatSync, lstatSync,
    (directory, _metadata, identity) =>
      recordCapturedTestTreeDirectoryIdentity(scannedDirectories, directory, identity),
    (path, _metadata, identity) =>
      recordCapturedTestTreeFileIdentity(scannedFiles, path, identity));
  verifyNativeExecutionEvidence(transaction, scanRoot, scannedDirectories, scannedFiles, evidence);
  if (pinnedDirectories) {
    verifyTestTreeDirectoryIdentities(pinnedDirectories, scannedDirectories);
  }
  if (pinnedFiles) {
    verifyTestTreeFileIdentities(pinnedFiles, scannedFiles);
  }
  if (pinnedIdentities) {
    verifyMandatoryTestIdentities(planned, (name) =>
      lstatSync(resolve('tests', name)), pinnedIdentities);
  }
  return { directories: scannedDirectories, files: scannedFiles };
}

// Reject malformed or repeated directory entries before path construction.
// Avoid lossy UTF-16 to UTF-8 conversion of malformed path strings.
export function hasUnpairedUtf16Surrogate(value) {
  if (typeof value !== 'string') return true;
  for (let i = 0; i < value.length; i++) {
    const unit = applyPredicate(portableCharCodeAt, value, [i]);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = applyPredicate(portableCharCodeAt, value, [++i]);
      if (next < 0xdc00 || next > 0xdfff) return true;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function validateTestTreeEntryName(name, seenNames) {
  // Reject names which can resolve differently on Windows or macOS.
  if (typeof name !== 'string' || name.length === 0 || name.length > 255 ||
      name === '.' || name === '..' || applyPredicate(executionStringIncludes, name, ['/']) ||
      applyPredicate(executionStringIncludes, name, ['\\']) || portableMatches(/[<>:"|?*]/, name) ||
      portableMatches(/[\x00-\x1f\x7f-\x9f]/, name) ||
      portableMatches(/[\p{Cf}\p{Zl}\p{Zp}]/u, name) || portableMatches(/[. ]$/, name) ||
      portableMatches(/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i, name) ||
      !(isIdentitySet(seenNames)) || name !== applyPredicate(portableNormalize, name, ['NFC']) ||
      hasUnpairedUtf16Surrogate(name) ||
      portableUtf8Length(name) > 255) {
    throw new Error('Invalid or duplicate test-tree directory entry');
  }
  // Case-insensitive hosts can map distinct spellings to the same entry.
  const portableKey = applyPredicate(portableLowerCase, name, []);
  if (applyPredicate(setHas, seenNames, [portableKey])) {
    throw new Error('Invalid or duplicate test-tree directory entry');
  }
  applyPredicate(setAdd, seenNames, [portableKey]);
}

// Guard against incomplete or contradictory directory-entry metadata.
export function validateTestTreeEntryShape(entry, boundary = null) {
  if (!entry || typeof entry !== 'object' || !hasSafeMetadataPrototypeChain(entry)) {
    throw new Error('Invalid test-tree directory entry type metadata');
  }
  // Snapshot accessor-backed predicate references before checking or invoking.
  // Never validate one function only to invoke a different getter result.
  const context = snapshotTypePredicates(entry, null, boundary);
  const { isDirectory, isFile, isSymbolicLink } = context;
  if (!isDirectTypePredicate(isDirectory) ||
      !isDirectTypePredicate(isFile) ||
      !isOptionalTypePredicate(isSymbolicLink)) {
    throw new Error('Invalid test-tree directory entry type metadata');
  }
  const directory = invokePredicateTransaction(entry, context, isDirectory);
  if (boundary !== null) boundary();
  const file = invokePredicateTransaction(entry, context, isFile);
  if (boundary !== null) boundary();
  if (typeof directory !== 'boolean' || typeof file !== 'boolean' ||
      (directory && file)) {
    throw new Error('Contradictory test-tree directory entry type metadata');
  }
  // An absent symlink method is permitted for legacy synthetic entries;
  // if it exists, its result must be a strict boolean, never a truthy alias.
  const symbolicLink = isSymbolicLink === undefined
    ? false : invokePredicateTransaction(entry, context, isSymbolicLink);
  if (isSymbolicLink !== undefined && boundary !== null) boundary();
  if (typeof symbolicLink !== 'boolean') {
    throw new Error('Invalid test-tree symbolic-link type metadata');
  }
  return { directory, file, symbolicLink };
}

// Require unambiguous lstat file-kind checks before accepting tree entries.
export function validateTestTreeStatType(metadata, kind) {
  const result = classifyStatPredicates(metadata, kind);
  if (result === 'invalid') {
    throw new Error('Invalid test-tree filesystem type metadata');
  }
  if (result === 'contradictory') {
    throw new Error('Contradictory test-tree filesystem type metadata');
  }
  return result === 'accepted';
}

// Reserve one byte for the POSIX NUL terminator at the 4096-byte limit.
// This is a conservative CI policy, not a universal OS guarantee.
// Distinguish an optional UNC prefix from repeated/mixed path separators.
export function hasAmbiguousTestTreeSeparators(path) {
  if (typeof path !== 'string' || path.length > MAX_PORTABLE_PATH_BYTES) return true;
  if (portableMatches(/^[A-Za-z]:/, path)) {
    if (path[2] !== '/' && path[2] !== '\\') return true;
    if (applyPredicate(executionStringIncludes,
      applyPredicate(executionStringSlice, path, [3]), [path[2] === '/' ? '\\' : '/'])) return true;
  }
  if (portableMatches(/[\\\\/]$/, path) && path !== '/' && path !== '\\' &&
      !portableMatches(/^[A-Za-z]:[\\\\/]$/, path)) return true;
  const unc = applyPredicate(executionStringStartsWith, path, ['\\\\']) ||
    applyPredicate(executionStringStartsWith, path, ['//']);
  const remainder = unc ? applyPredicate(executionStringSlice, path, [2]) : path;
  if (unc && applyPredicate(executionStringIncludes, remainder, [path[0] === '/' ? '\\' : '/'])) return true;
  if (unc) {
    let start = 0;
    for (let component = 0; component < 2; component++) {
      let end = start;
      while (end < remainder.length && remainder[end] !== '/' && remainder[end] !== '\\') {
        if (end - start >= 255) return true;
        end++;
      }
      if (end === start || isNonportablePathComponent(
        applyPredicate(executionStringSlice, remainder, [start, end]))) return true;
      start = end + 1;
    }
  }
  return (unc && (remainder[0] === '/' || remainder[0] === '\\')) ||
    portableMatches(/[\\/]{2}/, remainder) ||
    applyPredicate(executionStringStartsWith, path, ['\\/']) ||
    applyPredicate(executionStringStartsWith, path, ['/\\']);
}

// Check parent path components as well as the names discovered by readdir.
const MAX_PORTABLE_PATH_BYTES = 4095;
const MAX_PORTABLE_PATH_COMPONENTS = 128;

function portablePathComponentCount(path, start = 0) {
  let count = 0;
  let componentStart = start;
  for (let index = start; index <= path.length; index++) {
    if (index === path.length || path[index] === '/' || path[index] === '\\') {
      if (index > componentStart) count++;
      if (count > MAX_PORTABLE_PATH_COMPONENTS) return count;
      componentStart = index + 1;
    }
  }
  return count;
}

function isNonportablePathComponent(component) {
  return portableMatches(/[<>:"|?*]/, component) || portableMatches(/[. ]$/, component) ||
    portableMatches(/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i, component) ||
    portableUtf8Length(component) > 255;
}

export function hasNonportableTestTreePathComponent(path) {
  if (typeof path !== 'string' || path.length > MAX_PORTABLE_PATH_BYTES) return true;
  let start = portableMatches(/^[A-Za-z]:[\\/]/, path) ? 2 : 0;
  for (let index = start; index <= path.length; index++) {
    if (index === path.length || path[index] === '/' || path[index] === '\\') {
      if (index > start && isNonportablePathComponent(applyPredicate(executionStringSlice, path, [start, index]))) return true;
      start = index + 1;
    } else if (index - start >= 255) {
      return true;
    }
  }
  return false;
}

export function validateTestTreePathLength(path) {
  // UTF-16 code units provide a lower bound on UTF-8 byte length.
  if (typeof path === 'string' && path.length > MAX_PORTABLE_PATH_BYTES) {
    throw new Error('Test-tree UTF-8 path exceeds 4095-byte limit');
  }
  // Reject malformed UTF-16 before UTF-8 conversion and OS path handling.
  if (typeof path !== 'string' || path.length === 0 ||
      applyPredicate(executionStringIncludes, path, ['\0']) || hasUnpairedUtf16Surrogate(path) ||
      path !== applyPredicate(portableNormalize, path, ['NFC']) ||
      hasAmbiguousTestTreeSeparators(path) ||
      hasNonportableTestTreePathComponent(path) ||
      portableMatches(/[\x01-\x1f\x7f-\x9f]/, path) ||
      portableMatches(/[\p{Cf}\p{Zl}\p{Zp}]/u, path) ||
      portableMatches(/(?:^|[\\/])\.{1,2}(?=$|[\\/])/, path)) {
    throw new Error('Invalid test-tree UTF-8 path encoding');
  }
  if (portableUtf8Length(path) > MAX_PORTABLE_PATH_BYTES) {
    throw new Error('Test-tree UTF-8 path exceeds 4095-byte limit');
  }
  const start = portableMatches(/^[A-Za-z]:[\\/]/, path) ? 2 : 0;
  if (portablePathComponentCount(path, start) > MAX_PORTABLE_PATH_COMPONENTS) {
    throw new Error('Test-tree path exceeds 128-component limit');
  }
}

// Recursively inspect real subdirectories; never traverse symlink targets.
// Even untracked nested test files must fail rather than disappear from CI.
// Capture the complete directory membership before running any entry callbacks.
function snapshotScannerEntries(entries, remaining) {
  if (isInventoryProxy(entries) || !isInventoryArray(entries)) {
    throw new Error('Invalid test-tree directory inventory');
  }
  const length = entries.length;
  if (length > remaining) throw new Error('Nested tests scan exceeded entry limit');
  const snapshot = [];
  for (let index = 0; index < length; index++) {
    const descriptor = ownDescriptor(entries, index);
    if (!descriptor || !hasOwnInventoryProperty(descriptor, 'value')) {
      throw new Error('Invalid test-tree directory inventory');
    }
    defineInventoryProperty(snapshot, index, {
      __proto__: null, value: descriptor.value, enumerable: true, writable: false, configurable: false,
    });
  }
  return freezeSnapshot(snapshot);
}

// Pin all resolved entry descriptors before invoking any entry getter or predicate.
function captureScannerEntryDescriptors(entries) {
  const records = [];
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index];
    if (!entry || typeof entry !== 'object' || !hasSafeMetadataPrototypeChain(entry)) {
      throw new Error('Invalid test-tree directory entry type metadata');
    }
    const name = captureIdentityDescriptor(entry, 'name');
    const directory = captureIdentityDescriptor(entry, 'isDirectory');
    const file = captureIdentityDescriptor(entry, 'isFile');
    const symbolic = captureIdentityDescriptor(entry, 'isSymbolicLink');
    const lineage = descriptor => !descriptor.accessor && isDirectTypePredicate(descriptor.value)
      ? captureMetadataLineage(descriptor.value) : null;
    defineInventoryProperty(records, index, {
      __proto__: null, enumerable: true, writable: false, configurable: false,
      value: freezeSnapshot({ entry, name, directory, file, symbolic,
        receiverLineage: captureMetadataLineage(entry),
        directoryLineage: lineage(directory), fileLineage: lineage(file),
        symbolicLineage: lineage(symbolic) }),
    });
  }
  return freezeSnapshot(records);
}

function verifyScannerEntryDescriptors(record) {
  const { entry } = record;
  if (!hasSafeMetadataPrototypeChain(entry)) throw new Error('Unsafe metadata prototype chain');
  if (!sameMetadataLineage(entry, record.receiverLineage) ||
      !sameIdentityDescriptor(record.name, captureIdentityDescriptor(entry, 'name')) ||
      !sameIdentityDescriptor(record.directory, captureIdentityDescriptor(entry, 'isDirectory')) ||
      !sameIdentityDescriptor(record.file, captureIdentityDescriptor(entry, 'isFile')) ||
      !sameIdentityDescriptor(record.symbolic, captureIdentityDescriptor(entry, 'isSymbolicLink')) ||
      (record.directoryLineage !== null && !sameMetadataLineage(record.directory.value, record.directoryLineage)) ||
      (record.fileLineage !== null && !sameMetadataLineage(record.file.value, record.fileLineage)) ||
      (record.symbolicLineage !== null && !sameMetadataLineage(record.symbolic.value, record.symbolicLineage))) {
    throw new Error('Test-tree enumeration entry descriptor changed');
  }
}

// The native reader is module-private and returns fresh, unshared Dirents.
// The exported scanner never selects the private classification route.
function readPrivateScannerEntries(directory) {
  return readdirSync(directory, { withFileTypes: true });
}

export function validateNestedFilesystemTests(
  root, readEntries, inspectFile = null, inspectDirectory = null,
  onDirectory = null, onFile = null
) {
  return scanNestedFilesystemTests(root, readEntries, inspectFile, inspectDirectory,
    onDirectory, onFile);
}

// Scan-local accounting: rejected debits never change the counter.
function createScanResourceCounter(limit, errorMessage) {
  let used = 0;
  let remaining = limit;
  return freezeSnapshot({
    __proto__: null,
    charge(amount) {
      if (!isSafeIdentityInteger(amount) || amount < 0 || amount > remaining) {
        throw new Error(errorMessage);
      }
      used += amount;
      remaining -= amount;
      if (used + remaining !== limit) throw new Error('Test-tree resource accounting mismatch');
    },
    remaining() { return remaining; },
    evidence() {
      if (used + remaining !== limit) throw new Error('Test-tree resource accounting mismatch');
      return freezeSnapshot({ __proto__: null, limit, used, remaining });
    },
  });
}

// Validate a detached resource record without invoking getters or proxy traps.
 // Structural consistency alone does not establish execution provenance.
export function verifyScanResourceEvidence(evidence) {
  const keys = ['entries', 'descriptorChecks', 'pathUnits'];
  const limits = [10000, 2000000, MAX_INVENTORY_CODE_UNITS];
  const fields = ['limit', 'used', 'remaining'];
  const invalid = () => { throw new Error('Invalid test-tree resource evidence'); };
  function readRecord(record, names) {
    if (record === null || typeof record !== 'object' || isInventoryProxy(record) ||
        getMetadataPrototype(record) !== null ||
        !resourceIsFrozen(record) || resourceOwnKeys(record).length !== names.length) invalid();
    const values = [];
    for (let index = 0; index < names.length; index++) {
      const slot = ownDescriptor(record, names[index]);
      if (!slot || !hasOwnInventoryProperty(slot, 'value') || !slot.enumerable) invalid();
      appendExecutionValue(values, slot.value);
    }
    return values;
  }
  const counters = readRecord(evidence, keys);
  for (let index = 0; index < keys.length; index++) {
    const values = readRecord(counters[index], fields);
    const limit = values[0], used = values[1], remaining = values[2];
    if (limit !== limits[index] || !isSafeIdentityInteger(used) ||
        !isSafeIdentityInteger(remaining) || used < 0 || remaining < 0 ||
        sameDescriptorValue(used, -0) || sameDescriptorValue(remaining, -0) ||
        used > limit || remaining > limit || used !== limit - remaining) invalid();
  }
  return true;
}

// Canonical, bounded, ASCII-only transport. Decoding never registers custody.
const resourceEnvelopePattern = /^PALACO-BOOK1-RESOURCE-V1\nentries=(0|[1-9][0-9]{0,4})\ndescriptorChecks=(0|[1-9][0-9]{0,6})\npathUnits=(0|[1-9][0-9]{0,6})\n$/;

export function encodeScanResourceEnvelope(transaction, evidence) {
  verifyScanResourceTransaction(transaction, evidence);
  return 'PALACO-BOOK1-RESOURCE-V1\nentries=' + evidence.entries.used +
    '\ndescriptorChecks=' + evidence.descriptorChecks.used +
    '\npathUnits=' + evidence.pathUnits.used + '\n';
}

export function decodeScanResourceEnvelope(envelope) {
  const invalid = () => { throw new Error('Invalid test-tree resource envelope'); };
  if (typeof envelope !== 'string' || envelope.length > 128) invalid();
  const match = applyPredicate(executionRegExpExec, resourceEnvelopePattern, [envelope]);
  if (match === null || match[0] !== envelope) invalid();
  const counter = (limit, used) => freezeSnapshot({ __proto__: null, limit, used, remaining: limit - used });
  const evidence = freezeSnapshot({ __proto__: null,
    entries: counter(10000, +match[1]),
    descriptorChecks: counter(2000000, +match[2]),
    pathUnits: counter(MAX_INVENTORY_CODE_UNITS, +match[3]),
  });
  verifyScanResourceEvidence(evidence);
  return evidence;
}

// Integrity against a separately trusted digest, not a signature or custody proof.
const resourceDigestDomain = 'PALACO-BOOK1-RESOURCE-SHA256-V1\0';
const resourceDigestPattern = /^[0-9a-f]{64}$/;

export function digestScanResourceEnvelope(envelope) {
  decodeScanResourceEnvelope(envelope);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, [resourceDigestDomain, 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [envelope, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

export function verifyScanResourceEnvelopeDigest(envelope, expectedDigest) {
  if (typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest)) {
    throw new Error('Invalid test-tree resource digest');
  }
  if (digestScanResourceEnvelope(envelope) !== expectedDigest) {
    throw new Error('Test-tree resource digest mismatch');
  }
  return true;
}

// Membership authenticates object identity within this module instance only.
export function verifyScanResourceEvidenceCustody(evidence) {
  verifyScanResourceEvidence(evidence);
  if (applyPredicate(privateBaselineHas, privateNativeScanEvidence, [evidence])) {
    return 'NATIVE_SCAN';
  }
  if (applyPredicate(privateBaselineHas, privateExternalScanEvidence, [evidence])) {
    return 'EXTERNAL_SCAN';
  }
  throw new Error('Unregistered test-tree resource evidence');
}

// The caller obtains a one-use opaque request identity before executing a scan.
export function createScanResourceTransaction() {
  const transaction = freezeSnapshot({ __proto__: null });
  applyPredicate(privateBaselineAdd, privatePendingScanTransactions, [transaction]);
  return transaction;
}

export function executeScanResourceTransaction(transaction, root, readEntries,
  inspectFile = null, inspectDirectory = null, onDirectory = null, onFile = null) {
  // Consume before executing callbacks, including on failure or reentrancy.
  if (!applyPredicate(scanTransactionDelete, privatePendingScanTransactions, [transaction])) {
    throw new Error('Invalid or consumed test-tree scan transaction');
  }
  const evidence = scanNestedFilesystemTests(root, readEntries, inspectFile, inspectDirectory,
    onDirectory, onFile);
  applyPredicate(scanTransactionSet, privateScanTransactions, [transaction, evidence]);
  return evidence;
}

export function verifyScanResourceTransaction(transaction, evidence) {
  const source = verifyScanResourceEvidenceCustody(evidence);
  if (applyPredicate(scanTransactionGet, privateScanTransactions, [transaction]) !== evidence) {
    throw new Error('Test-tree resource evidence transaction mismatch');
  }
  return source;
}

// A structurally valid external scan must never satisfy the native runner gate.
export function verifyNativeScanResourceTransaction(transaction, evidence) {
  if (verifyScanResourceTransaction(transaction, evidence) !== 'NATIVE_SCAN') {
    throw new Error('Native test-tree resource evidence required');
  }
  return true;
}

// Independently account for the captured inventory keys. This verifies totals,
 // not identity provenance; the native transaction gate is separately mandatory.
export function reconcileNativeInventoryResources(root, directories, files, evidence) {
  verifyScanResourceEvidence(evidence);
  const mismatch = () => { throw new Error('Native test-tree inventory resource mismatch'); };
  if (!isIdentityMap(directories) || !isIdentityMap(files) || typeof root !== 'string') mismatch();
  validateTestTreePathLength(root);
  const directoryCount = mapSize(directories);
  const fileCount = mapSize(files);
  if (directoryCount < 1 || directoryCount > 10001 || fileCount > 10000 ||
      directoryCount + fileCount - 1 !== evidence.entries.used ||
      !applyPredicate(mapHas, directories, [root]) || evidence.descriptorChecks.used !== 0) mismatch();
  let units = 0;
  for (let kind = 0; kind < 2; kind++) {
    const inventory = kind === 0 ? directories : files;
    const count = kind === 0 ? directoryCount : fileCount;
    const iterator = openIdentityIterator(inventory);
    for (let index = 0; index < count; index++) {
      const step = nextIdentityEntry(iterator);
      if (step.done) mismatch();
      const path = step.value[0];
      if (typeof path !== 'string' || (kind === 1 && applyPredicate(mapHas, directories, [path]))) mismatch();
      validateTestTreePathLength(path);
      if (path.length > MAX_INVENTORY_CODE_UNITS - units) mismatch();
      units += path.length;
    }
    if (!nextIdentityEntry(iterator).done) mismatch();
  }
  if (units !== evidence.pathUnits.used) mismatch();
  return true;
}

// Bind exact path and kind membership to the issued evidence, not just totals.
export function verifyScanInventoryMembership(transaction, evidence, directories, files) {
  verifyScanResourceTransaction(transaction, evidence);
  const mismatch = () => { throw new Error('Test-tree scan membership mismatch'); };
  const expected = applyPredicate(scanTransactionGet, privateScanMembership, [evidence]);
  if (!expected || !isIdentityMap(directories) || !isIdentityMap(files) ||
      mapSize(directories) + mapSize(files) !== mapSize(expected)) mismatch();
  const iterator = openIdentityIterator(expected);
  for (let index = 0; index < mapSize(expected); index++) {
    const step = nextIdentityEntry(iterator);
    if (step.done) mismatch();
    const path = step.value[0];
    const isDirectory = step.value[1] === 'directory';
    if (!applyPredicate(mapHas, isDirectory ? directories : files, [path]) ||
        applyPredicate(mapHas, isDirectory ? files : directories, [path])) mismatch();
  }
  if (!nextIdentityEntry(iterator).done) mismatch();
  return true;
}

// Verify exact numeric identity values against private scanner snapshots.
export function verifyScanFilesystemIdentities(transaction, evidence, directories, files) {
  verifyScanInventoryMembership(transaction, evidence, directories, files);
  const mismatch = () => { throw new Error('Test-tree scan filesystem identity mismatch'); };
  const expected = applyPredicate(scanTransactionGet, privateScanIdentities, [evidence]);
  if (!expected || mapSize(expected) !== mapSize(directories) + mapSize(files)) mismatch();
  const iterator = openIdentityIterator(expected);
  for (let index = 0; index < mapSize(expected); index++) {
    const step = nextIdentityEntry(iterator);
    if (step.done) mismatch();
    const path = step.value[0];
    const original = step.value[1];
    const isFile = applyPredicate(mapHas, files, [path]);
    const observed = applyPredicate(mapGet, isFile ? files : directories, [path]);
    if (!observed || typeof observed !== 'object' || isInventoryProxy(observed)) mismatch();
    const dev = ownDescriptor(observed, 'dev');
    const ino = ownDescriptor(observed, 'ino');
    if (!dev || !ino || !hasOwnInventoryProperty(dev, 'value') ||
        !hasOwnInventoryProperty(ino, 'value') ||
        !isSafeIdentityInteger(original.dev) || original.dev < 0 ||
        !isSafeIdentityInteger(original.ino) || original.ino <= 0 ||
        dev.value !== original.dev || ino.value !== original.ino ||
        (isFile && original.nlink !== 1)) mismatch();
  }
  if (!nextIdentityEntry(iterator).done) mismatch();
  return true;
}

// Export the exact captured identities, not caller-provided inventory values.
// Path framing uses UTF-16 code-unit lengths; paths have already passed scan validation.
export function encodeScanFilesystemManifest(transaction, evidence) {
  verifyScanResourceTransaction(transaction, evidence);
  const membership = applyPredicate(scanTransactionGet, privateScanMembership, [evidence]);
  const identities = applyPredicate(scanTransactionGet, privateScanIdentities, [evidence]);
  const invalid = () => { throw new Error('Incomplete test-tree filesystem manifest'); };
  if (!membership || !identities || mapSize(membership) !== mapSize(identities) ||
      mapSize(membership) !== evidence.entries.used + 1) invalid();
  const paths = [];
  const iterator = openIdentityIterator(membership);
  for (let index = 0; index < mapSize(membership); index++) {
    const step = nextIdentityEntry(iterator);
    if (step.done) invalid();
    appendExecutionValue(paths, step.value[0]);
  }
  if (!nextIdentityEntry(iterator).done) invalid();
  applyPredicate(sortExecutionNames, paths, []);
  let manifest = 'PALACO-BOOK1-FILESYSTEM-V1\ncount=' + paths.length + '\n';
  let units = 0;
  for (let index = 0; index < paths.length; index++) {
    const path = paths[index];
    const kind = applyPredicate(mapGet, membership, [path]);
    const identity = applyPredicate(mapGet, identities, [path]);
    validateTestTreePathLength(path);
    if (!identity || !isSafeIdentityInteger(identity.dev) || identity.dev < 0 ||
        !isSafeIdentityInteger(identity.ino) || identity.ino <= 0 ||
        (kind !== 'directory' && kind !== 'file') ||
        (kind === 'file' && identity.nlink !== 1)) invalid();
    if (path.length > MAX_INVENTORY_CODE_UNITS - units) invalid();
    units += path.length;
    manifest += (kind === 'directory' ? 'D' : 'F') + ':' + path.length + ':' + path +
      ':' + identity.dev + ':' + identity.ino + ':' + (kind === 'file' ? '1' : '-') + '\n';
  }
  if (units !== evidence.pathUnits.used) invalid();
  return manifest;
}

export function digestScanFilesystemManifest(transaction, evidence) {
  const manifest = encodeScanFilesystemManifest(transaction, evidence);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-FILESYSTEM-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [manifest, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

// Content commitment to a single verified scan, not a unique transaction nonce.
export function encodeScanTransactionCommitment(transaction, evidence) {
  const source = verifyScanResourceTransaction(transaction, evidence);
  const resourceDigest = digestScanResourceEnvelope(encodeScanResourceEnvelope(transaction, evidence));
  const filesystemDigest = digestScanFilesystemManifest(transaction, evidence);
  return 'PALACO-BOOK1-TRANSACTION-V1\nsource=' + source +
    '\nresource=' + resourceDigest + '\nfilesystem=' + filesystemDigest + '\n';
}

export function digestScanTransactionCommitment(transaction, evidence) {
  const commitment = encodeScanTransactionCommitment(transaction, evidence);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-TRANSACTION-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [commitment, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

export function verifyScanTransactionCommitment(transaction, evidence, expectedDigest) {
  if (typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest)) {
    throw new Error('Invalid test-tree transaction digest');
  }
  if (digestScanTransactionCommitment(transaction, evidence) !== expectedDigest) {
    throw new Error('Test-tree transaction digest mismatch');
  }
  return true;
}

// Detached verification never consults or registers private scanner custody.
export function verifyDetachedScanEvidence(envelope, manifest, commitment, expectedDigest) {
  const invalid = () => { throw new Error('Invalid detached test-tree evidence'); };
  const evidence = decodeScanResourceEnvelope(envelope);
  if (typeof manifest !== 'string' || manifest.length > 4600000 ||
      typeof commitment !== 'string' || commitment.length > 256 ||
      typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest)) invalid();
  const header = applyPredicate(executionRegExpExec, /^PALACO-BOOK1-FILESYSTEM-V1\ncount=([1-9][0-9]{0,4})\n/, [manifest]);
  if (!header || +header[1] !== evidence.entries.used + 1) invalid();
  const linePattern = /([DF]):([1-9][0-9]{0,3}):/y;
  const tailPattern = /:(0|[1-9][0-9]{0,15}):([1-9][0-9]{0,15}):([1-])\n/y;
  let offset = header[0].length, units = 0, previous = null;
  let directories = 0;
  for (let index = 0; index < +header[1]; index++) {
    linePattern.lastIndex = offset;
    const prefix = applyPredicate(executionRegExpExec, linePattern, [manifest]);
    if (!prefix) invalid();
    const length = +prefix[2];
    const start = linePattern.lastIndex;
    const path = applyPredicate(executionStringSlice, manifest, [start, start + length]);
    if (path.length !== length || (previous !== null && path <= previous)) invalid();
    validateTestTreePathLength(path);
    previous = path;
    units += length;
    if (units > MAX_INVENTORY_CODE_UNITS) invalid();
    tailPattern.lastIndex = start + length;
    const tail = applyPredicate(executionRegExpExec, tailPattern, [manifest]);
    if (!tail || !isSafeIdentityInteger(+tail[1]) || !isSafeIdentityInteger(+tail[2]) ||
        tail[3] !== (prefix[1] === 'D' ? '-' : '1')) invalid();
    if (prefix[1] === 'D') directories++;
    offset = tailPattern.lastIndex;
  }
  if (offset !== manifest.length || units !== evidence.pathUnits.used || directories === 0) invalid();
  const sourceMatch = applyPredicate(executionRegExpExec,
    /^PALACO-BOOK1-TRANSACTION-V1\nsource=(NATIVE_SCAN|EXTERNAL_SCAN)\nresource=([0-9a-f]{64})\nfilesystem=([0-9a-f]{64})\n$/, [commitment]);
  if (!sourceMatch || sourceMatch[0] !== commitment ||
      (sourceMatch[1] === 'NATIVE_SCAN' && evidence.descriptorChecks.used !== 0)) invalid();
  const hashText = (domain, value) => {
    const hash = createHash('sha256');
    applyPredicate(resourceHashUpdate, hash, [domain, 'utf8']);
    applyPredicate(resourceHashUpdate, hash, [value, 'utf8']);
    return applyPredicate(resourceHashDigest, hash, ['hex']);
  };
  if (digestScanResourceEnvelope(envelope) !== sourceMatch[2] ||
      hashText('PALACO-BOOK1-FILESYSTEM-SHA256-V1\0', manifest) !== sourceMatch[3] ||
      hashText('PALACO-BOOK1-TRANSACTION-SHA256-V1\0', commitment) !== expectedDigest) invalid();
  return freezeSnapshot({ __proto__: null, integrity: 'VERIFIED', claimedSource: sourceMatch[1],
    custody: 'UNVERIFIED', authorization: 'DENY' });
}

// Storage is opt-in and requires a caller-controlled trusted directory.
// Publish without replacing an existing evidence record.
const MAX_STORED_EVIDENCE_BYTES = 13000000;
export function persistDetachedScanEvidence(directory, envelope, manifest, commitment, expectedDigest) {
  verifyDetachedScanEvidence(envelope, manifest, commitment, expectedDigest);
  const bytes = Buffer.from(envelope + commitment + manifest, 'utf8');
  if (bytes.length > MAX_STORED_EVIDENCE_BYTES) throw new Error('Stored evidence exceeds byte limit');
  const root = realpathSync(directory);
  const staging = mkdtempSync(join(root, '.palaco-evidence-'));
  const temporary = join(staging, 'record');
  const destination = join(root, expectedDigest + '.evidence');
  try {
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally { closeSync(fd); }
    // A hard link publishes a fully written file atomically and never overwrites.
    linkSync(temporary, destination);
    const directoryFd = openSync(root, 'r');
    try { fsyncSync(directoryFd); } finally { closeSync(directoryFd); }
    return destination;
  } finally { rmSync(staging, { recursive: true, force: true }); }
}

export function readPersistedScanEvidence(directory, expectedDigest) {
  if (typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest)) throw new Error('Invalid stored evidence digest');
  if (typeof fsConstants.O_NOFOLLOW !== 'number' || typeof fsConstants.O_NONBLOCK !== 'number') {
    throw new Error('Safe evidence file opening unavailable');
  }
  const path = join(realpathSync(directory), expectedDigest + '.evidence');
  const fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  let text;
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.size < 1 || before.size > MAX_STORED_EVIDENCE_BYTES) {
      throw new Error('Invalid stored evidence file');
    }
    const bytes = Buffer.alloc(before.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const n = readSync(fd, bytes, used, bytes.length - used, null);
      if (n === 0) break;
      used += n;
    }
    const after = fstatSync(fd);
    if (used !== before.size || after.size !== before.size ||
        after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) {
      throw new Error('Stored evidence changed during read');
    }
    text = bytes.subarray(0, used).toString('utf8');
    if (!Buffer.from(text, 'utf8').equals(bytes.subarray(0, used))) {
      throw new Error('Invalid stored evidence UTF-8');
    }
  } finally { closeSync(fd); }
  const prefix = applyPredicate(executionRegExpExec,
    /^(PALACO-BOOK1-RESOURCE-V1\nentries=[0-9]{1,5}\ndescriptorChecks=[0-9]{1,7}\npathUnits=[0-9]{1,7}\n)(PALACO-BOOK1-TRANSACTION-V1\nsource=(?:NATIVE_SCAN|EXTERNAL_SCAN)\nresource=[0-9a-f]{64}\nfilesystem=[0-9a-f]{64}\n)/, [text]);
  if (!prefix) throw new Error('Invalid stored evidence framing');
  return verifyDetachedScanEvidence(prefix[1],
    applyPredicate(executionStringSlice, text, [prefix[0].length]), prefix[2], expectedDigest);
}

// Canonical historical ledger snapshots; append returns a new snapshot.
// A separately trusted count and head are mandatory for rollback detection.
const evidenceLedgerHeader = 'PALACO-BOOK1-LEDGER-V1\n';
const evidenceLedgerGenesis = '0'.repeat(64);
const MAX_EVIDENCE_LEDGER_RECORDS = 1000;

function evidenceLedgerHash(record) {
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-LEDGER-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [record, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

function parseEvidenceLedger(ledger, expectedCount, expectedHead) {
  const invalid = () => { throw new Error('Invalid historical evidence ledger'); };
  if (typeof ledger !== 'string' || ledger.length > 210000 ||
      !isSafeIdentityInteger(expectedCount) || expectedCount < 0 ||
      sameDescriptorValue(expectedCount, -0) || expectedCount > MAX_EVIDENCE_LEDGER_RECORDS ||
      typeof expectedHead !== 'string' || expectedHead.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedHead) ||
      !applyPredicate(executionStringStartsWith, ledger, [evidenceLedgerHeader])) invalid();
  const pattern = /([1-9][0-9]{0,3}):([0-9a-f]{64}):([0-9a-f]{64}):([0-9a-f]{64})\n/y;
  const digests = [];
  const seen = new IdentitySet();
  let head = evidenceLedgerGenesis, offset = evidenceLedgerHeader.length;
  for (let index = 1; index <= expectedCount; index++) {
    pattern.lastIndex = offset;
    const match = applyPredicate(executionRegExpExec, pattern, [ledger]);
    if (!match || +match[1] !== index || match[2] !== head ||
        applyPredicate(setHas, seen, [match[3]])) invalid();
    const record = match[1] + ':' + match[2] + ':' + match[3] + '\n';
    head = evidenceLedgerHash(record);
    if (head !== match[4]) invalid();
    applyPredicate(setAdd, seen, [match[3]]);
    appendExecutionValue(digests, match[3]);
    offset = pattern.lastIndex;
  }
  if (offset !== ledger.length || head !== expectedHead) invalid();
  return { head, digests, seen };
}

export function createEvidenceLedger() {
  return freezeSnapshot({ __proto__: null, ledger: evidenceLedgerHeader,
    count: 0, head: evidenceLedgerGenesis, authorization: 'DENY' });
}

export function verifyHistoricalEvidenceLedger(directory, ledger, expectedCount, expectedHead) {
  const parsed = parseEvidenceLedger(ledger, expectedCount, expectedHead);
  for (let index = 0; index < parsed.digests.length; index++) {
    readPersistedScanEvidence(directory, parsed.digests[index]);
  }
  return freezeSnapshot({ __proto__: null, count: expectedCount, head: parsed.head,
    integrity: 'VERIFIED', custody: 'UNVERIFIED', authorization: 'DENY' });
}

export function appendHistoricalEvidenceLedger(directory, ledger, expectedCount, expectedHead, digest) {
  const parsed = parseEvidenceLedger(ledger, expectedCount, expectedHead);
  if (expectedCount === MAX_EVIDENCE_LEDGER_RECORDS ||
      typeof digest !== 'string' || digest.length !== 64 ||
      !portableMatches(resourceDigestPattern, digest) ||
      applyPredicate(setHas, parsed.seen, [digest])) {
    throw new Error('Invalid historical evidence ledger append');
  }
  for (let index = 0; index < parsed.digests.length; index++) {
    readPersistedScanEvidence(directory, parsed.digests[index]);
  }
  readPersistedScanEvidence(directory, digest);
  const count = expectedCount + 1;
  const record = count + ':' + parsed.head + ':' + digest;
  const head = evidenceLedgerHash(record + '\n');
  return freezeSnapshot({ __proto__: null, ledger: ledger + record + ':' + head + '\n',
    count, head, authorization: 'DENY' });
}

// Checkpoint signatures bind an externally pinned Ed25519 public key and ledger anchor.
export function encodeHistoricalEvidenceCheckpoint(count, head, signerFingerprint) {
  if (!isSafeIdentityInteger(count) || count < 0 || count > MAX_EVIDENCE_LEDGER_RECORDS ||
      sameDescriptorValue(count, -0) || typeof head !== 'string' || head.length !== 64 ||
      !portableMatches(resourceDigestPattern, head) ||
      (count === 0 && head !== evidenceLedgerGenesis) ||
      typeof signerFingerprint !== 'string' || signerFingerprint.length !== 64 ||
      !portableMatches(resourceDigestPattern, signerFingerprint)) {
    throw new Error('Invalid historical evidence checkpoint');
  }
  return 'PALACO-BOOK1-CHECKPOINT-ED25519-V1\0count=' + count +
    '\nhead=' + head + '\nsigner=' + signerFingerprint + '\n';
}

export function verifySignedHistoricalEvidenceCheckpoint(directory, ledger, count, head,
  trustedPublicKeyHex, expectedFingerprint, signatureHex) {
  // Canonical Ed25519 SPKI DER: fixed algorithm identifier and 32-byte public key.
  if (typeof trustedPublicKeyHex !== 'string' || trustedPublicKeyHex.length !== 88 ||
      !portableMatches(/^302a300506032b6570032100[0-9a-f]{64}$/, trustedPublicKeyHex) ||
      typeof signatureHex !== 'string' || signatureHex.length !== 128 ||
      !portableMatches(/^[0-9a-f]{128}$/, signatureHex)) {
    throw new Error('Invalid historical checkpoint key or signature');
  }
  const keyBytes = Buffer.from(trustedPublicKeyHex, 'hex');
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [keyBytes]);
  const fingerprint = applyPredicate(resourceHashDigest, hash, ['hex']);
  if (fingerprint !== expectedFingerprint) throw new Error('Historical checkpoint signer mismatch');
  const message = encodeHistoricalEvidenceCheckpoint(count, head, fingerprint);
  const key = createPublicKey({ key: keyBytes, format: 'der', type: 'spki' });
  if (!verifySignature(null, Buffer.from(message, 'utf8'), key, Buffer.from(signatureHex, 'hex'))) {
    throw new Error('Historical checkpoint signature mismatch');
  }
  verifyHistoricalEvidenceLedger(directory, ledger, count, head);
  return freezeSnapshot({ __proto__: null, count, head, signerFingerprint: fingerprint,
    integrity: 'VERIFIED', signature: 'VERIFIED', custody: 'UNVERIFIED', authorization: 'DENY' });
}

// The trust roster is supplied independently of the untrusted signatures.
// Require every roster member to attest the identical checkpoint (2 to 8 keys).
export function verifyHistoricalEvidenceWitnessQuorum(directory, ledger, count, head,
  trustedRoster, signatures) {
  const invalid = () => { throw new Error('Invalid historical checkpoint witness quorum'); };
  if (isInventoryProxy(trustedRoster) || isInventoryProxy(signatures) ||
      !isInventoryArray(trustedRoster) || !isInventoryArray(signatures) ||
      trustedRoster.length < 2 || trustedRoster.length > 8 ||
      signatures.length !== trustedRoster.length) invalid();
  const pins = new IdentitySet();
  const keys = new IdentitySet();
  const snapshot = [];
  function ownValue(record, name) {
    if (!record || typeof record !== 'object' || isInventoryProxy(record)) invalid();
    const descriptor = ownDescriptor(record, name);
    if (!descriptor || !hasOwnInventoryProperty(descriptor, 'value')) invalid();
    return descriptor.value;
  }
  for (let index = 0; index < trustedRoster.length; index++) {
    const member = ownValue(trustedRoster, index);
    const signature = ownValue(signatures, index);
    const key = ownValue(member, 'publicKeyHex');
    const fingerprint = ownValue(member, 'fingerprint');
    if (typeof key !== 'string' || key.length !== 88 ||
        !portableMatches(/^302a300506032b6570032100[0-9a-f]{64}$/, key) ||
        typeof fingerprint !== 'string' || fingerprint.length !== 64 ||
        !portableMatches(resourceDigestPattern, fingerprint) ||
        typeof signature !== 'string' || signature.length !== 128 ||
        !portableMatches(/^[0-9a-f]{128}$/, signature) ||
        applyPredicate(setHas, pins, [fingerprint]) ||
        applyPredicate(setHas, keys, [key])) invalid();
    applyPredicate(setAdd, pins, [fingerprint]);
    applyPredicate(setAdd, keys, [key]);
    appendExecutionValue(snapshot, freezeSnapshot({ __proto__: null, key, fingerprint, signature }));
  }
  // Check all signatures before performing the potentially expensive ledger read.
  for (let index = 0; index < snapshot.length; index++) {
    const { key, fingerprint, signature } = snapshot[index];
    const bytes = Buffer.from(key, 'hex');
    const hash = createHash('sha256');
    applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0', 'utf8']);
    applyPredicate(resourceHashUpdate, hash, [bytes]);
    if (applyPredicate(resourceHashDigest, hash, ['hex']) !== fingerprint) invalid();
    const message = encodeHistoricalEvidenceCheckpoint(count, head, fingerprint);
    const publicKey = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (!verifySignature(null, Buffer.from(message, 'utf8'), publicKey, Buffer.from(signature, 'hex'))) invalid();
  }
  verifyHistoricalEvidenceLedger(directory, ledger, count, head);
  return freezeSnapshot({ __proto__: null, count, head, witnesses: snapshot.length,
    signatureQuorum: 'VERIFIED', independence: 'UNVERIFIED', custody: 'UNVERIFIED',
    authorization: 'DENY' });
}

// Require the selected evidence to belong to the exact signed historical ledger.
export function verifyIntegratedHistoricalEvidence(directory, ledger, count, head,
  trustedRoster, signatures, selectedDigest) {
  if (typeof selectedDigest !== 'string' || selectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, selectedDigest)) {
    throw new Error('Invalid selected historical evidence digest');
  }
  const parsed = parseEvidenceLedger(ledger, count, head);
  if (!applyPredicate(setHas, parsed.seen, [selectedDigest])) {
    throw new Error('Selected evidence absent from historical ledger');
  }
  const quorum = verifyHistoricalEvidenceWitnessQuorum(directory, ledger, count, head,
    trustedRoster, signatures);
  return freezeSnapshot({ __proto__: null, count, head, selectedDigest,
    witnesses: quorum.witnesses, integrity: 'VERIFIED', membership: 'VERIFIED',
    signatureQuorum: quorum.signatureQuorum, independence: 'UNVERIFIED',
    custody: 'UNVERIFIED', freshness: 'UNVERIFIED', authorization: 'DENY' });
}

// Canonical roster transport does not establish governance authority.
export function encodeTrustedWitnessRoster(roster) {
  const invalid = () => { throw new Error('Invalid canonical witness roster'); };
  if (isInventoryProxy(roster) || !isInventoryArray(roster) ||
      roster.length < 2 || roster.length > 8) invalid();
  const records = [];
  const pins = new IdentitySet();
  for (let index = 0; index < roster.length; index++) {
    const slot = ownDescriptor(roster, index);
    if (!slot || !hasOwnInventoryProperty(slot, 'value')) invalid();
    const member = slot.value;
    if (!member || typeof member !== 'object' || isInventoryProxy(member) ||
        resourceOwnKeys(member).length !== 2) invalid();
    const keySlot = ownDescriptor(member, 'publicKeyHex');
    const pinSlot = ownDescriptor(member, 'fingerprint');
    if (!keySlot || !pinSlot || !hasOwnInventoryProperty(keySlot, 'value') ||
        !hasOwnInventoryProperty(pinSlot, 'value')) invalid();
    const key = keySlot.value, pin = pinSlot.value;
    if (typeof key !== 'string' || key.length !== 88 ||
        !portableMatches(/^302a300506032b6570032100[0-9a-f]{64}$/, key) ||
        typeof pin !== 'string' || pin.length !== 64 ||
        !portableMatches(resourceDigestPattern, pin) || applyPredicate(setHas, pins, [pin])) invalid();
    const hash = createHash('sha256');
    applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0', 'utf8']);
    applyPredicate(resourceHashUpdate, hash, [Buffer.from(key, 'hex')]);
    if (applyPredicate(resourceHashDigest, hash, ['hex']) !== pin) invalid();
    applyPredicate(setAdd, pins, [pin]);
    appendExecutionValue(records, pin + ':' + key + '\n');
  }
  applyPredicate(sortExecutionNames, records, []);
  let encoded = 'PALACO-BOOK1-WITNESS-ROSTER-V1\ncount=' + records.length + '\n';
  for (let index = 0; index < records.length; index++) encoded += records[index];
  return encoded;
}

export function decodeTrustedWitnessRoster(encoded) {
  const invalid = () => { throw new Error('Invalid canonical witness roster'); };
  if (typeof encoded !== 'string' || encoded.length > 1400) invalid();
  const header = applyPredicate(executionRegExpExec, /^PALACO-BOOK1-WITNESS-ROSTER-V1\ncount=([2-8])\n/, [encoded]);
  if (!header) invalid();
  const pattern = /([0-9a-f]{64}):(302a300506032b6570032100[0-9a-f]{64})\n/y;
  const roster = [];
  let offset = header[0].length;
  for (let index = 0; index < +header[1]; index++) {
    pattern.lastIndex = offset;
    const match = applyPredicate(executionRegExpExec, pattern, [encoded]);
    if (!match) invalid();
    appendExecutionValue(roster, freezeSnapshot({ __proto__: null, fingerprint: match[1], publicKeyHex: match[2] }));
    offset = pattern.lastIndex;
  }
  if (offset !== encoded.length || encodeTrustedWitnessRoster(roster) !== encoded) invalid();
  return freezeSnapshot(roster);
}

// V2 signatures bind the complete canonical roster, not just individual keys.
export function digestTrustedWitnessRoster(encoded) {
  decodeTrustedWitnessRoster(encoded);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-WITNESS-ROSTER-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [encoded, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

export function encodeRosterBoundHistoricalCheckpoint(count, head, fingerprint, rosterDigest) {
  encodeHistoricalEvidenceCheckpoint(count, head, fingerprint);
  if (typeof rosterDigest !== 'string' || rosterDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, rosterDigest)) {
    throw new Error('Invalid witness roster digest');
  }
  return 'PALACO-BOOK1-CHECKPOINT-ED25519-V2\0count=' + count +
    '\nhead=' + head + '\nsigner=' + fingerprint + '\nroster=' + rosterDigest + '\n';
}

export function verifyRosterBoundHistoricalCheckpoint(directory, ledger, count, head,
  encodedRoster, expectedRosterDigest, signatures) {
  const invalid = () => { throw new Error('Invalid roster-bound historical checkpoint'); };
  const roster = decodeTrustedWitnessRoster(encodedRoster);
  const digest = digestTrustedWitnessRoster(encodedRoster);
  if (digest !== expectedRosterDigest || isInventoryProxy(signatures) ||
      !isInventoryArray(signatures) || signatures.length !== roster.length) invalid();
  for (let index = 0; index < roster.length; index++) {
    const slot = ownDescriptor(signatures, index);
    if (!slot || !hasOwnInventoryProperty(slot, 'value') ||
        typeof slot.value !== 'string' || slot.value.length !== 128 ||
        !portableMatches(/^[0-9a-f]{128}$/, slot.value)) invalid();
    const member = roster[index];
    const message = encodeRosterBoundHistoricalCheckpoint(count, head, member.fingerprint, digest);
    const key = createPublicKey({ key: Buffer.from(member.publicKeyHex, 'hex'), format: 'der', type: 'spki' });
    if (!verifySignature(null, Buffer.from(message, 'utf8'), key, Buffer.from(slot.value, 'hex'))) invalid();
  }
  verifyHistoricalEvidenceLedger(directory, ledger, count, head);
  return freezeSnapshot({ __proto__: null, count, head, rosterDigest: digest,
    witnesses: roster.length, signatureQuorum: 'VERIFIED', independence: 'UNVERIFIED',
    custody: 'UNVERIFIED', authorization: 'DENY' });
}

// Revocation snapshots are cumulative sets; a trusted current digest is mandatory.
const MAX_REVOKED_WITNESS_KEYS = 1000;
const revocationHeader = 'PALACO-BOOK1-WITNESS-REVOCATION-V1\n';

export function encodeWitnessRevocations(fingerprints) {
  const invalid = () => { throw new Error('Invalid witness revocation registry'); };
  if (isInventoryProxy(fingerprints) || !isInventoryArray(fingerprints) ||
      fingerprints.length > MAX_REVOKED_WITNESS_KEYS) invalid();
  const records = [], seen = new IdentitySet();
  for (let index = 0; index < fingerprints.length; index++) {
    const slot = ownDescriptor(fingerprints, index);
    if (!slot || !hasOwnInventoryProperty(slot, 'value')) invalid();
    const pin = slot.value;
    if (typeof pin !== 'string' || pin.length !== 64 ||
        !portableMatches(resourceDigestPattern, pin) || applyPredicate(setHas, seen, [pin])) invalid();
    applyPredicate(setAdd, seen, [pin]);
    appendExecutionValue(records, pin);
  }
  applyPredicate(sortExecutionNames, records, []);
  let encoded = revocationHeader + 'count=' + records.length + '\n';
  for (let index = 0; index < records.length; index++) encoded += records[index] + '\n';
  return encoded;
}

export function decodeWitnessRevocations(encoded) {
  const invalid = () => { throw new Error('Invalid witness revocation registry'); };
  if (typeof encoded !== 'string' || encoded.length > 65100) invalid();
  const header = applyPredicate(executionRegExpExec,
    /^PALACO-BOOK1-WITNESS-REVOCATION-V1\ncount=(0|[1-9][0-9]{0,3})\n/, [encoded]);
  if (!header || +header[1] > MAX_REVOKED_WITNESS_KEYS) invalid();
  const records = [];
  const pattern = /([0-9a-f]{64})\n/y;
  let offset = header[0].length;
  for (let index = 0; index < +header[1]; index++) {
    pattern.lastIndex = offset;
    const match = applyPredicate(executionRegExpExec, pattern, [encoded]);
    if (!match) invalid();
    appendExecutionValue(records, match[1]);
    offset = pattern.lastIndex;
  }
  if (offset !== encoded.length || encodeWitnessRevocations(records) !== encoded) invalid();
  return freezeSnapshot(records);
}

export function digestWitnessRevocations(encoded) {
  decodeWitnessRevocations(encoded);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-WITNESS-REVOCATION-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [encoded, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

export function extendWitnessRevocations(previous, expectedPreviousDigest, fingerprint) {
  const records = decodeWitnessRevocations(previous);
  if (digestWitnessRevocations(previous) !== expectedPreviousDigest) {
    throw new Error('Witness revocation anchor mismatch');
  }
  const extended = [];
  for (let index = 0; index < records.length; index++) appendExecutionValue(extended, records[index]);
  appendExecutionValue(extended, fingerprint);
  const encoded = encodeWitnessRevocations(extended);
  return freezeSnapshot({ __proto__: null, encoded, digest: digestWitnessRevocations(encoded),
    count: extended.length, authorization: 'DENY' });
}

export function verifyRevocationAwareHistoricalCheckpoint(directory, ledger, count, head,
  encodedRoster, expectedRosterDigest, signatures, encodedRevocations, expectedRevocationDigest) {
  const revoked = decodeWitnessRevocations(encodedRevocations);
  const digest = digestWitnessRevocations(encodedRevocations);
  if (digest !== expectedRevocationDigest) throw new Error('Witness revocation anchor mismatch');
  const roster = decodeTrustedWitnessRoster(encodedRoster);
  const revokedSet = new IdentitySet();
  for (let index = 0; index < revoked.length; index++) applyPredicate(setAdd, revokedSet, [revoked[index]]);
  for (let index = 0; index < roster.length; index++) {
    if (applyPredicate(setHas, revokedSet, [roster[index].fingerprint])) {
      throw new Error('Revoked historical checkpoint witness');
    }
  }
  const verified = verifyRosterBoundHistoricalCheckpoint(directory, ledger, count, head,
    encodedRoster, expectedRosterDigest, signatures);
  return freezeSnapshot({ __proto__: null, count, head, rosterDigest: verified.rosterDigest,
    revocationDigest: digest, witnesses: verified.witnesses, signatureQuorum: 'VERIFIED',
    revocationCheck: 'VERIFIED', freshness: 'UNVERIFIED', independence: 'UNVERIFIED',
    custody: 'UNVERIFIED', authorization: 'DENY' });
}

// A succession is a dual-consent transition, not proof of current governance.
export function encodeWitnessSuccession(generation, previousRoster, nextRoster,
  previousRevocations, nextRevocations, role, fingerprint) {
  const invalid = () => { throw new Error('Invalid witness succession'); };
  if (!isSafeIdentityInteger(generation) || generation < 1 ||
      (role !== 'OUTGOING' && role !== 'INCOMING')) invalid();
  const values = [previousRoster, nextRoster, previousRevocations, nextRevocations, fingerprint];
  for (let index = 0; index < values.length; index++) {
    if (typeof values[index] !== 'string' || values[index].length !== 64 ||
        !portableMatches(resourceDigestPattern, values[index])) invalid();
  }
  if (previousRoster === nextRoster) invalid();
  return 'PALACO-BOOK1-WITNESS-SUCCESSION-ED25519-V1\0generation=' + generation +
    '\npreviousRoster=' + previousRoster + '\nnextRoster=' + nextRoster +
    '\npreviousRevocations=' + previousRevocations + '\nnextRevocations=' + nextRevocations +
    '\nrole=' + role + '\nsigner=' + fingerprint + '\n';
}

export function verifyWitnessSuccession(generation, previousRoster, expectedPreviousRoster,
  nextRoster, previousRevocations, expectedPreviousRevocations, nextRevocations,
  outgoingSignatures, incomingSignatures) {
  const invalid = () => { throw new Error('Invalid witness succession'); };
  const oldMembers = decodeTrustedWitnessRoster(previousRoster);
  const newMembers = decodeTrustedWitnessRoster(nextRoster);
  const oldPin = digestTrustedWitnessRoster(previousRoster);
  const newPin = digestTrustedWitnessRoster(nextRoster);
  const oldRev = digestWitnessRevocations(previousRevocations);
  const newRev = digestWitnessRevocations(nextRevocations);
  if (oldPin !== expectedPreviousRoster || oldRev !== expectedPreviousRevocations || oldPin === newPin) invalid();
  const earlier = decodeWitnessRevocations(previousRevocations);
  const later = decodeWitnessRevocations(nextRevocations);
  const oldSet = new IdentitySet(), newSet = new IdentitySet();
  for (let i = 0; i < earlier.length; i++) applyPredicate(setAdd, oldSet, [earlier[i]]);
  for (let i = 0; i < later.length; i++) applyPredicate(setAdd, newSet, [later[i]]);
  for (let i = 0; i < earlier.length; i++) if (!applyPredicate(setHas, newSet, [earlier[i]])) invalid();
  const check = (members, signatures, revoked, role) => {
    if (isInventoryProxy(signatures) || !isInventoryArray(signatures) || signatures.length !== members.length) invalid();
    for (let i = 0; i < members.length; i++) {
      const member = members[i], slot = ownDescriptor(signatures, i);
      if (applyPredicate(setHas, revoked, [member.fingerprint]) || !slot ||
          !hasOwnInventoryProperty(slot, 'value') || typeof slot.value !== 'string' ||
          slot.value.length !== 128 || !portableMatches(/^[0-9a-f]{128}$/, slot.value)) invalid();
      const message = encodeWitnessSuccession(generation, oldPin, newPin, oldRev, newRev, role, member.fingerprint);
      const key = createPublicKey({ key: Buffer.from(member.publicKeyHex, 'hex'), format: 'der', type: 'spki' });
      if (!verifySignature(null, Buffer.from(message, 'utf8'), key, Buffer.from(slot.value, 'hex'))) invalid();
    }
  };
  check(oldMembers, outgoingSignatures, oldSet, 'OUTGOING');
  check(newMembers, incomingSignatures, newSet, 'INCOMING');
  return freezeSnapshot({ __proto__: null, generation, previousRosterDigest: oldPin,
    rosterDigest: newPin, previousRevocationDigest: oldRev, revocationDigest: newRev,
    succession: 'VERIFIED', freshness: 'UNVERIFIED', independence: 'UNVERIFIED', authorization: 'DENY' });
}

// Seconds since Unix epoch; the caller must supply independently trusted time.
const MAX_CHECKPOINT_VALIDITY_SECONDS = 1800;
export function encodeCheckpointFreshness(generation, count, head, rosterDigest,
  revocationDigest, issuedAt, expiresAt, timeFingerprint) {
  const invalid = () => { throw new Error('Invalid checkpoint freshness attestation'); };
  encodeHistoricalEvidenceCheckpoint(count, head, timeFingerprint);
  if (!isSafeIdentityInteger(generation) || generation < 1 ||
      !isSafeIdentityInteger(issuedAt) || issuedAt < 1 ||
      !isSafeIdentityInteger(expiresAt) || expiresAt <= issuedAt ||
      expiresAt - issuedAt > MAX_CHECKPOINT_VALIDITY_SECONDS ||
      typeof rosterDigest !== 'string' || rosterDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, rosterDigest) ||
      typeof revocationDigest !== 'string' || revocationDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, revocationDigest)) invalid();
  return 'PALACO-BOOK1-CHECKPOINT-FRESHNESS-ED25519-V1\0generation=' + generation +
    '\ncount=' + count + '\nhead=' + head + '\nroster=' + rosterDigest +
    '\nrevocations=' + revocationDigest + '\nissuedAt=' + issuedAt +
    '\nexpiresAt=' + expiresAt + '\ntimeSigner=' + timeFingerprint + '\n';
}

export function verifyFreshHistoricalCheckpoint(directory, ledger, count, head,
  generation, encodedRoster, expectedRosterDigest, signatures,
  encodedRevocations, expectedRevocationDigest, issuedAt, expiresAt, trustedNow,
  timePublicKeyHex, expectedTimeFingerprint, timeSignature) {
  const invalid = () => { throw new Error('Invalid checkpoint freshness attestation'); };
  const message = encodeCheckpointFreshness(generation, count, head, expectedRosterDigest,
    expectedRevocationDigest, issuedAt, expiresAt, expectedTimeFingerprint);
  if (!isSafeIdentityInteger(trustedNow) || trustedNow < issuedAt || trustedNow >= expiresAt ||
      typeof timePublicKeyHex !== 'string' || timePublicKeyHex.length !== 88 ||
      !portableMatches(/^302a300506032b6570032100[0-9a-f]{64}$/, timePublicKeyHex) ||
      typeof timeSignature !== 'string' || timeSignature.length !== 128 ||
      !portableMatches(/^[0-9a-f]{128}$/, timeSignature)) invalid();
  const bytes = Buffer.from(timePublicKeyHex, 'hex');
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [bytes]);
  if (applyPredicate(resourceHashDigest, hash, ['hex']) !== expectedTimeFingerprint) invalid();
  const roster = decodeTrustedWitnessRoster(encodedRoster);
  const revoked = decodeWitnessRevocations(encodedRevocations);
  for (let i = 0; i < roster.length; i++) {
    if (roster[i].fingerprint === expectedTimeFingerprint) invalid();
  }
  for (let i = 0; i < revoked.length; i++) {
    if (revoked[i] === expectedTimeFingerprint) invalid();
  }
  const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  if (!verifySignature(null, Buffer.from(message, 'utf8'), key, Buffer.from(timeSignature, 'hex'))) invalid();
  const checkpoint = verifyRevocationAwareHistoricalCheckpoint(directory, ledger, count, head,
    encodedRoster, expectedRosterDigest, signatures, encodedRevocations, expectedRevocationDigest);
  return freezeSnapshot({ __proto__: null, generation, count, head,
    rosterDigest: checkpoint.rosterDigest, revocationDigest: checkpoint.revocationDigest,
    witnesses: checkpoint.witnesses, signatureQuorum: 'VERIFIED', revocationCheck: 'VERIFIED',
    freshness: 'VERIFIED_AGAINST_SUPPLIED_TIME', issuedAt, expiresAt,
    timeFingerprint: expectedTimeFingerprint, independence: 'UNVERIFIED',
    custody: 'UNVERIFIED', authorization: 'DENY' });
}

// Pin the entire previously accepted governance state, not just its generation.
export function digestGovernanceState(generation, count, head, rosterDigest, revocationDigest, issuedAt, timeFingerprint) {
  if (!isSafeIdentityInteger(issuedAt) || issuedAt < 1 || issuedAt >= Number.MAX_SAFE_INTEGER) {
    throw new Error('Invalid governance state timestamp');
  }
  encodeCheckpointFreshness(generation, count, head, rosterDigest, revocationDigest,
    issuedAt, issuedAt + 1, timeFingerprint);
  const message = 'PALACO-BOOK1-GOVERNANCE-STATE-SHA256-V1\0generation=' + generation +
    '\ncount=' + count + '\nhead=' + head + '\nroster=' + rosterDigest +
    '\nrevocations=' + revocationDigest + '\nissuedAt=' + issuedAt +
    '\ntimeSigner=' + timeFingerprint + '\n';
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, [message, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

// Require a strict one-generation advance and an exact historical prefix.
// Unchanged roster/revocations may advance; changed policy needs dual consent.
// Time signer rotation is deliberately unsupported by this gate.
export function verifyMonotonicGovernanceAdvance(directory, previous, expectedPreviousDigest,
  next, trustedNow, timePublicKeyHex, outgoingSignatures, incomingSignatures) {
  const invalid = () => { throw new Error('Invalid monotonic governance advance'); };
  const fields = ['generation', 'ledger', 'count', 'head', 'roster', 'revocations',
    'issuedAt', 'timeFingerprint'];
  const snapshot = (record, candidate) => {
    if (!record || typeof record !== 'object' || isInventoryProxy(record)) invalid();
    const result = { __proto__: null };
    const names = candidate ? [...fields, 'expiresAt', 'signatures', 'timeSignature'] : fields;
    for (let i = 0; i < names.length; i++) {
      const slot = ownDescriptor(record, names[i]);
      if (!slot || !hasOwnInventoryProperty(slot, 'value')) invalid();
      defineInventoryProperty(result, names[i], { __proto__: null, value: slot.value });
    }
    return freezeSnapshot(result);
  };
  const old = snapshot(previous, false), current = snapshot(next, true);
  const oldRoster = digestTrustedWitnessRoster(old.roster);
  const oldRevocations = digestWitnessRevocations(old.revocations);
  const nextRoster = digestTrustedWitnessRoster(current.roster);
  const nextRevocations = digestWitnessRevocations(current.revocations);
  const oldDigest = digestGovernanceState(old.generation, old.count, old.head, oldRoster,
    oldRevocations, old.issuedAt, old.timeFingerprint);
  if (oldDigest !== expectedPreviousDigest || !isSafeIdentityInteger(current.generation) ||
      current.generation !== old.generation + 1 || current.issuedAt <= old.issuedAt ||
      current.count < old.count || current.timeFingerprint !== old.timeFingerprint) invalid();
  parseEvidenceLedger(old.ledger, old.count, old.head);
  parseEvidenceLedger(current.ledger, current.count, current.head);
  if (!applyPredicate(executionStringStartsWith, current.ledger, [old.ledger])) invalid();
  if (oldRoster !== nextRoster) {
    verifyWitnessSuccession(current.generation, old.roster, oldRoster, current.roster,
      old.revocations, oldRevocations, current.revocations, outgoingSignatures, incomingSignatures);
  } else if (oldRevocations !== nextRevocations) {
    // No unsigned policy changes, even if they only add revocations.
    invalid();
  }
  const verified = verifyFreshHistoricalCheckpoint(directory, current.ledger, current.count,
    current.head, current.generation, current.roster, nextRoster, current.signatures,
    current.revocations, nextRevocations, current.issuedAt, current.expiresAt, trustedNow,
    timePublicKeyHex, current.timeFingerprint, current.timeSignature);
  const digest = digestGovernanceState(current.generation, current.count, current.head,
    nextRoster, nextRevocations, current.issuedAt, current.timeFingerprint);
  return freezeSnapshot({ __proto__: null, previousDigest: oldDigest, digest,
    generation: current.generation, count: current.count, head: current.head,
    continuity: 'VERIFIED', freshness: verified.freshness, authorization: 'DENY' });
}

// Compare independently verified sibling advances; never select a winning branch.
export function compareVerifiedGovernanceAdvances(directory, previous, expectedPreviousDigest,
  left, right, trustedNow, timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming) {
  const a = verifyMonotonicGovernanceAdvance(directory, previous, expectedPreviousDigest,
    left, trustedNow, timePublicKeyHex, leftOutgoing, leftIncoming);
  const b = verifyMonotonicGovernanceAdvance(directory, previous, expectedPreviousDigest,
    right, trustedNow, timePublicKeyHex, rightOutgoing, rightIncoming);
  if (a.previousDigest !== b.previousDigest || a.generation !== b.generation) {
    throw new Error('Incomparable verified governance advances');
  }
  const first = a.digest < b.digest ? a.digest : b.digest;
  const second = a.digest < b.digest ? b.digest : a.digest;
  const conflict = first !== second;
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, ['previous=' + a.previousDigest +
    '\ngeneration=' + a.generation + '\nfirst=' + first + '\nsecond=' + second + '\n', 'utf8']);
  const comparisonDigest = applyPredicate(resourceHashDigest, hash, ['hex']);
  return freezeSnapshot({ __proto__: null, previousDigest: a.previousDigest,
    generation: a.generation, firstDigest: first, secondDigest: second,
    comparisonDigest, verdict: conflict ? 'SPLIT_VIEW' : 'MATCH',
    disposition: conflict ? 'QUARANTINE_REQUIRED' : 'NO_CONFLICT_OBSERVED',
    independence: 'UNVERIFIED', authorization: 'DENY' });
}

// Trusted local directory, cooperating writers only. A crash may leave a lock;
// never remove a stale lock automatically. The head is a digest anchor, not authority.
function readGovernanceHead(root) {
  if (typeof fsConstants.O_NOFOLLOW !== 'number' || typeof fsConstants.O_NONBLOCK !== 'number') {
    throw new Error('Safe governance head opening unavailable');
  }
  const fd = openSync(join(root, 'governance.head'), fsConstants.O_RDONLY |
    fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size !== 65) throw new Error('Invalid stored governance head');
    const bytes = Buffer.alloc(66);
    let used = 0;
    while (used < bytes.length) {
      const n = readSync(fd, bytes, used, bytes.length - used, null);
      if (n === 0) break;
      used += n;
    }
    const after = fstatSync(fd);
    if (used !== 65 || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs ||
        after.ctimeMs !== stat.ctimeMs) throw new Error('Invalid stored governance head');
    const text = bytes.subarray(0, used).toString('latin1');
    if (!portableMatches(/^[0-9a-f]{64}\n$/, text)) throw new Error('Invalid stored governance head');
    return applyPredicate(executionStringSlice, text, [0, 64]);
  } finally { closeSync(fd); }
}

function syncGovernanceDirectory(root) {
  const fd = openSync(root, 'r');
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function publishGovernanceHead(root, digest, initialize) {
  const staging = mkdtempSync(join(root, '.palaco-governance-'));
  const temporary = join(staging, 'head');
  try {
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      writeFileSync(fd, digest + '\n', 'utf8');
      fsyncSync(fd);
    } finally { closeSync(fd); }
    const target = join(root, 'governance.head');
    if (initialize) linkSync(temporary, target);
    else renameSync(temporary, target);
    syncGovernanceDirectory(root);
  } finally { rmSync(staging, { recursive: true, force: true }); }
}

function withGovernanceWriter(root, operation) {
  const lock = join(root, 'governance.lock');
  const fd = openSync(lock, 'wx', 0o600);
  try {
    fsyncSync(fd);
    syncGovernanceDirectory(root);
    return operation();
  } finally {
    closeSync(fd);
    unlinkSync(lock);
    syncGovernanceDirectory(root);
  }
}

export function initializeGovernanceHead(directory, trustedInitialDigest) {
  if (typeof trustedInitialDigest !== 'string' || trustedInitialDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, trustedInitialDigest)) {
    throw new Error('Invalid initial governance anchor');
  }
  const root = realpathSync(directory);
  return withGovernanceWriter(root, () => {
    publishGovernanceHead(root, trustedInitialDigest, true);
    return freezeSnapshot({ __proto__: null, digest: trustedInitialDigest, authorization: 'DENY' });
  });
}

export function readGovernanceAnchor(directory) {
  return readGovernanceHead(realpathSync(directory));
}

export function compareAndSwapGovernanceHead(directory, previous, expectedPreviousDigest,
  next, trustedNow, timePublicKeyHex, outgoingSignatures, incomingSignatures) {
  const root = realpathSync(directory);
  return withGovernanceWriter(root, () => {
    if (readGovernanceHead(root) !== expectedPreviousDigest) {
      throw new Error('Stored governance anchor mismatch');
    }
    const verified = verifyMonotonicGovernanceAdvance(root, previous, expectedPreviousDigest,
      next, trustedNow, timePublicKeyHex, outgoingSignatures, incomingSignatures);
    if (readGovernanceHead(root) !== expectedPreviousDigest) {
      throw new Error('Stored governance anchor mismatch');
    }
    publishGovernanceHead(root, verified.digest, false);
    return freezeSnapshot({ __proto__: null, previousDigest: verified.previousDigest,
      digest: verified.digest, generation: verified.generation, storage: 'PUBLISHED',
      continuity: verified.continuity, authorization: 'DENY' });
  });
}

// Read-only recovery observation; a lock is not proof of writer death.
export function observeGovernanceRecovery(directory, previousDigest, nextDigest) {
  const valid = value => typeof value === 'string' && value.length === 64 &&
    portableMatches(resourceDigestPattern, value);
  if (!valid(previousDigest) || !valid(nextDigest) || previousDigest === nextDigest) {
    throw new Error('Invalid governance recovery anchors');
  }
  const root = realpathSync(directory);
  const observedDigest = readGovernanceHead(root);
  let lockPresent = false;
  try {
    const stat = lstatSync(join(root, 'governance.lock'));
    if (!stat.isFile() || stat.size !== 0 || stat.nlink !== 1) {
      throw new Error('Invalid governance recovery lock');
    }
    lockPresent = true;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (readGovernanceHead(root) !== observedDigest) throw new Error('Governance head changed during recovery observation');
  const disposition = observedDigest === previousDigest ? 'PREVIOUS_HEAD' :
    observedDigest === nextDigest ? 'NEXT_HEAD' : 'UNEXPECTED_HEAD';
  return freezeSnapshot({ __proto__: null, previousDigest, nextDigest, observedDigest,
    lockPresent, disposition, authorization: 'DENY' });
}

export function encodeGovernanceRecoveryAttestation(previousDigest, nextDigest, observedDigest,
  lockPresent, challenge, recoveryFingerprint) {
  const values = [previousDigest, nextDigest, observedDigest, challenge, recoveryFingerprint];
  for (let i = 0; i < values.length; i++) {
    if (typeof values[i] !== 'string' || values[i].length !== 64 ||
        !portableMatches(resourceDigestPattern, values[i])) throw new Error('Invalid recovery attestation');
  }
  if (previousDigest === nextDigest || typeof lockPresent !== 'boolean') throw new Error('Invalid recovery attestation');
  return 'PALACO-BOOK1-GOVERNANCE-RECOVERY-ED25519-V1\0previous=' + previousDigest +
    '\nnext=' + nextDigest + '\nobserved=' + observedDigest + '\nlock=' + (lockPresent ? '1' : '0') +
    '\nchallenge=' + challenge + '\nsigner=' + recoveryFingerprint + '\n';
}

export function verifyGovernanceRecoveryAttestation(directory, previousDigest, nextDigest,
  trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, signature) {
  const invalid = () => { throw new Error('Invalid recovery attestation'); };
  if (typeof recoveryPublicKeyHex !== 'string' || recoveryPublicKeyHex.length !== 88 ||
      !portableMatches(/^302a300506032b6570032100[0-9a-f]{64}$/, recoveryPublicKeyHex) ||
      typeof signature !== 'string' || signature.length !== 128 ||
      !portableMatches(/^[0-9a-f]{128}$/, signature)) invalid();
  const bytes = Buffer.from(recoveryPublicKeyHex, 'hex');
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-CHECKPOINT-KEY-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [bytes]);
  if (applyPredicate(resourceHashDigest, hash, ['hex']) !== expectedRecoveryFingerprint) invalid();
  const observation = observeGovernanceRecovery(directory, previousDigest, nextDigest);
  const message = encodeGovernanceRecoveryAttestation(previousDigest, nextDigest,
    observation.observedDigest, observation.lockPresent, trustedChallenge, expectedRecoveryFingerprint);
  const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  if (!verifySignature(null, Buffer.from(message, 'utf8'), key, Buffer.from(signature, 'hex'))) invalid();
  return freezeSnapshot({ __proto__: null, previousDigest, nextDigest,
    observedDigest: observation.observedDigest, lockPresent: observation.lockPresent,
    disposition: observation.disposition, signature: 'VERIFIED', independence: 'UNVERIFIED',
    writerDeath: 'UNVERIFIED', recoveryExecution: 'BLOCKED', authorization: 'DENY' });
}

// Read-only consolidated review. Neither matching observations nor recovery
// signatures authorize publication, lock removal or selection of a branch.
export function reviewSovereignGovernance(directory, previous, expectedPreviousDigest,
  left, right, trustedNow, timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming,
  selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature) {
  const comparison = compareVerifiedGovernanceAdvances(directory, previous, expectedPreviousDigest,
    left, right, trustedNow, timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming);
  if (selectedNextDigest !== comparison.firstDigest && selectedNextDigest !== comparison.secondDigest) {
    throw new Error('Recovery candidate absent from verified governance comparison');
  }
  // Separate recovery signer from both candidate rosters, the previous roster,
  // the time signer and all supplied revocation snapshots.
  for (const state of [previous, left, right]) {
    const roster = decodeTrustedWitnessRoster(ownDescriptor(state, 'roster').value);
    const revoked = decodeWitnessRevocations(ownDescriptor(state, 'revocations').value);
    if (ownDescriptor(state, 'timeFingerprint').value === expectedRecoveryFingerprint) {
      throw new Error('Recovery signer role overlap');
    }
    for (let i = 0; i < roster.length; i++) {
      if (roster[i].fingerprint === expectedRecoveryFingerprint) throw new Error('Recovery signer role overlap');
    }
    for (let i = 0; i < revoked.length; i++) {
      if (revoked[i] === expectedRecoveryFingerprint) throw new Error('Recovery signer revoked');
    }
  }
  const recovery = verifyGovernanceRecoveryAttestation(directory, expectedPreviousDigest,
    selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature);
  const quarantine = comparison.verdict === 'SPLIT_VIEW' || recovery.disposition === 'UNEXPECTED_HEAD';
  return freezeSnapshot({ __proto__: null, generation: comparison.generation,
    previousDigest: comparison.previousDigest, comparisonDigest: comparison.comparisonDigest,
    firstDigest: comparison.firstDigest, secondDigest: comparison.secondDigest,
    selectedNextDigest, observedDigest: recovery.observedDigest, lockPresent: recovery.lockPresent,
    comparisonVerdict: comparison.verdict, recoveryDisposition: recovery.disposition,
    recoverySignature: recovery.signature, disposition: quarantine ? 'QUARANTINE_REQUIRED' : 'REVIEW_REQUIRED',
    independence: 'UNVERIFIED', writerDeath: 'UNVERIFIED', recoveryExecution: 'BLOCKED',
    authorization: 'DENY' });
}

// Detached review transport is structural evidence, never verified custody.
export function encodeGovernanceReviewEnvelope(review) {
  const invalid = () => { throw new Error('Invalid governance review envelope'); };
  if (!review || typeof review !== 'object' || isInventoryProxy(review)) invalid();
  const names = ['generation', 'previousDigest', 'comparisonDigest', 'firstDigest', 'secondDigest',
    'selectedNextDigest', 'observedDigest', 'lockPresent'];
  const values = { __proto__: null };
  for (let i = 0; i < names.length; i++) {
    const slot = ownDescriptor(review, names[i]);
    if (!slot || !hasOwnInventoryProperty(slot, 'value')) invalid();
    defineInventoryProperty(values, names[i], { __proto__: null, value: slot.value });
  }
  const v = values;
  if (!isSafeIdentityInteger(v.generation) || v.generation < 2 || typeof v.lockPresent !== 'boolean') invalid();
  for (let i = 1; i < 7; i++) {
    const value = v[names[i]];
    if (typeof value !== 'string' || value.length !== 64 || !portableMatches(resourceDigestPattern, value)) invalid();
  }
  if (v.firstDigest > v.secondDigest || v.previousDigest === v.firstDigest ||
      v.previousDigest === v.secondDigest ||
      (v.selectedNextDigest !== v.firstDigest && v.selectedNextDigest !== v.secondDigest)) invalid();
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-GOVERNANCE-COMPARISON-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, ['previous=' + v.previousDigest +
    '\ngeneration=' + v.generation + '\nfirst=' + v.firstDigest + '\nsecond=' + v.secondDigest + '\n', 'utf8']);
  if (applyPredicate(resourceHashDigest, hash, ['hex']) !== v.comparisonDigest) invalid();
  return 'PALACO-BOOK1-GOVERNANCE-REVIEW-V1\ngeneration=' + v.generation +
    '\nprevious=' + v.previousDigest + '\ncomparison=' + v.comparisonDigest +
    '\nfirst=' + v.firstDigest + '\nsecond=' + v.secondDigest +
    '\nselected=' + v.selectedNextDigest + '\nobserved=' + v.observedDigest +
    '\nlock=' + (v.lockPresent ? '1' : '0') + '\n';
}

export function decodeGovernanceReviewEnvelope(encoded) {
  const invalid = () => { throw new Error('Invalid governance review envelope'); };
  if (typeof encoded !== 'string' || encoded.length > 600) invalid();
  const m = applyPredicate(executionRegExpExec,
    /^PALACO-BOOK1-GOVERNANCE-REVIEW-V1\ngeneration=([1-9][0-9]{0,15})\nprevious=([0-9a-f]{64})\ncomparison=([0-9a-f]{64})\nfirst=([0-9a-f]{64})\nsecond=([0-9a-f]{64})\nselected=([0-9a-f]{64})\nobserved=([0-9a-f]{64})\nlock=([01])\n$/, [encoded]);
  if (!m || m[0] !== encoded) invalid();
  const v = { __proto__: null, generation: +m[1], previousDigest: m[2], comparisonDigest: m[3],
    firstDigest: m[4], secondDigest: m[5], selectedNextDigest: m[6], observedDigest: m[7],
    lockPresent: m[8] === '1' };
  if (encodeGovernanceReviewEnvelope(v) !== encoded) invalid();
  const split = v.firstDigest !== v.secondDigest;
  const recoveryDisposition = v.observedDigest === v.previousDigest ? 'PREVIOUS_HEAD' :
    v.observedDigest === v.selectedNextDigest ? 'NEXT_HEAD' : 'UNEXPECTED_HEAD';
  return freezeSnapshot({ __proto__: null, ...v, comparisonVerdict: split ? 'SPLIT_VIEW' : 'MATCH',
    recoveryDisposition, disposition: split || recoveryDisposition === 'UNEXPECTED_HEAD' ?
      'QUARANTINE_REQUIRED' : 'REVIEW_REQUIRED', structure: 'VERIFIED',
    sourceEvidence: 'UNVERIFIED', custody: 'UNVERIFIED', recoveryExecution: 'BLOCKED',
    authorization: 'DENY' });
}

// A detached digest proves integrity against its supplied anchor, not provenance.
export function digestGovernanceReviewEnvelope(encoded) {
  decodeGovernanceReviewEnvelope(encoded);
  const hash = createHash('sha256');
  applyPredicate(resourceHashUpdate, hash, ['PALACO-BOOK1-GOVERNANCE-REVIEW-SHA256-V1\0', 'utf8']);
  applyPredicate(resourceHashUpdate, hash, [encoded, 'utf8']);
  return applyPredicate(resourceHashDigest, hash, ['hex']);
}

export function verifyGovernanceReviewCommitment(encoded, expectedDigest) {
  if (typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest) ||
      digestGovernanceReviewEnvelope(encoded) !== expectedDigest) {
    throw new Error('Governance review commitment mismatch');
  }
  const review = decodeGovernanceReviewEnvelope(encoded);
  return freezeSnapshot({ __proto__: null, ...review, digest: expectedDigest,
    integrity: 'VERIFIED_AGAINST_SUPPLIED_DIGEST', sourceEvidence: 'UNVERIFIED',
    custody: 'UNVERIFIED', authorization: 'DENY' });
}

// Reproduce the review from source inputs and compare the entire canonical envelope.
// This rechecks a current observation, not custody of a past observation.
export function reverifyGovernanceReviewCommitment(encoded, expectedDigest,
  directory, previous, expectedPreviousDigest, left, right, trustedNow,
  timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming,
  selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature) {
  const detached = verifyGovernanceReviewCommitment(encoded, expectedDigest);
  const live = reviewSovereignGovernance(directory, previous, expectedPreviousDigest,
    left, right, trustedNow, timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming,
    selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature);
  if (encodeGovernanceReviewEnvelope(live) !== encoded) {
    throw new Error('Governance review source reproduction mismatch');
  }
  return freezeSnapshot({ __proto__: null, ...detached, sourceEvidence: 'REVERIFIED',
    observation: 'REPRODUCED', custody: 'UNVERIFIED', independence: 'UNVERIFIED',
    recoveryExecution: 'BLOCKED', authorization: 'DENY' });
}

// Quarantine publication requires live source reproduction, not a detached claim.
export function persistGovernanceQuarantine(encoded, expectedDigest,
  directory, previous, expectedPreviousDigest, left, right, trustedNow,
  timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming,
  selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature) {
  const root = realpathSync(directory);
  const review = reverifyGovernanceReviewCommitment(encoded, expectedDigest,
    root, previous, expectedPreviousDigest, left, right, trustedNow,
    timePublicKeyHex, leftOutgoing, leftIncoming, rightOutgoing, rightIncoming,
    selectedNextDigest, trustedChallenge, recoveryPublicKeyHex, expectedRecoveryFingerprint, recoverySignature);
  if (review.disposition !== 'QUARANTINE_REQUIRED') throw new Error('Governance quarantine not required');
  const staging = mkdtempSync(join(root, '.palaco-quarantine-'));
  const temporary = join(staging, 'review');
  const destination = join(root, expectedDigest + '.quarantine');
  try {
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      writeFileSync(fd, encoded, 'utf8');
      fsyncSync(fd);
    } finally { closeSync(fd); }
    linkSync(temporary, destination);
    syncGovernanceDirectory(root);
    return freezeSnapshot({ __proto__: null, digest: expectedDigest,
      storage: 'PUBLISHED', disposition: 'QUARANTINE_REQUIRED',
      recoveryExecution: 'BLOCKED', authorization: 'DENY' });
  } finally { rmSync(staging, { recursive: true, force: true }); }
}

export function readGovernanceQuarantine(directory, expectedDigest) {
  const invalid = () => { throw new Error('Invalid stored governance quarantine'); };
  if (typeof expectedDigest !== 'string' || expectedDigest.length !== 64 ||
      !portableMatches(resourceDigestPattern, expectedDigest)) invalid();
  if (typeof fsConstants.O_NOFOLLOW !== 'number' || typeof fsConstants.O_NONBLOCK !== 'number') invalid();
  const fd = openSync(join(realpathSync(directory), expectedDigest + '.quarantine'),
    fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  let encoded;
  try {
    const before = fstatSync(fd);
    if (!before.isFile() || before.size < 1 || before.size > 600) invalid();
    const bytes = Buffer.alloc(before.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const n = readSync(fd, bytes, used, bytes.length - used, null);
      if (n === 0) break;
      used += n;
    }
    const after = fstatSync(fd);
    if (used !== before.size || after.size !== before.size ||
        after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) invalid();
    encoded = bytes.subarray(0, used).toString('latin1');
  } finally { closeSync(fd); }
  const verified = verifyGovernanceReviewCommitment(encoded, expectedDigest);
  if (verified.disposition !== 'QUARANTINE_REQUIRED') invalid();
  return freezeSnapshot({ __proto__: null, ...verified, storage: 'READ',
    sourceEvidence: 'UNVERIFIED', custody: 'UNVERIFIED', authorization: 'DENY' });
}

// All native execution evidence checks are mandatory and ordered.
export function verifyNativeExecutionEvidence(transaction, root, directories, files, evidence) {
  verifyNativeScanResourceTransaction(transaction, evidence);
  reconcileNativeInventoryResources(root, directories, files, evidence);
  verifyScanFilesystemIdentities(transaction, evidence, directories, files);
  verifyUniqueTestTreeInodes(directories, files);
  // Recheck identity values after inode reconciliation, which may inspect metadata.
  verifyScanFilesystemIdentities(transaction, evidence, directories, files);
  return true;
}

function scanNestedFilesystemTests(
  root, readEntries, inspectFile, inspectDirectory, onDirectory, onFile
) {
  const privateEnumeration = readEntries === readPrivateScannerEntries;
  const pending = [{ directory: root, depth: 0 }];
  const membership = new IdentityMap();
  const capturedIdentities = new IdentityMap();
  const entryBudget = createScanResourceCounter(10000, 'Test-tree enumeration entry resource budget exceeded');
  const descriptorBudget = createScanResourceCounter(2000000, 'Test-tree enumeration descriptor reconciliation budget exceeded');
  const pathBudget = createScanResourceCounter(MAX_INVENTORY_CODE_UNITS, 'Test-tree cumulative path resource budget exceeded');
  while (pending.length > 0) {
    const { directory, depth } = pending.pop();
    if (depth > 20) throw new Error('Nested tests scan exceeded depth limit');
    validateTestTreePathLength(directory);
    if (depth === 0) {
      pathBudget.charge(directory.length);
      applyPredicate(mapSet, membership, [directory, 'directory']);
    }
    // Revalidate directory metadata just before enumerating each path.
    // Dirent alone cannot detect a parent replaced after its discovery.
    let entryMetadata = null;
    let entryIdentity = null;
    if (inspectDirectory) {
      entryMetadata = inspectDirectory(directory);
      entryIdentity = captureStatIdentity(entryMetadata, 'directory', true);
      if (entryIdentity === null) {
        throw new Error('Test-tree directory became an unsafe filesystem entry');
      }
      // Pin the original values before an observer can mutate its metadata.
      applyPredicate(mapSet, capturedIdentities, [directory, entryIdentity]);
      if (onDirectory) onDirectory(directory, entryMetadata, entryIdentity);
    }
    const seenNames = new IdentitySet();
    const entries = snapshotScannerEntries(readEntries(directory), entryBudget.remaining());
    entryBudget.charge(entries.length);
    const records = captureScannerEntryDescriptors(entries);
    // Reconcile all entries at executable metadata boundaries. Charge a
    // scan-wide budget before invoking each additional full reconciliation.
    const boundary = privateEnumeration ? null : () => {
      descriptorBudget.charge(records.length);
      for (let index = 0; index < records.length; index++) {
        verifyScannerEntryDescriptors(records[index]);
      }
    };
    const validatedEntries = [];
    for (let index = 0; index < entries.length; index++) {
      const record = records[index];
      verifyScannerEntryDescriptors(record);
      const entry = entries[index];
      // Read the potentially accessor-backed name once; use that validated value.
      if (!entry || typeof entry !== 'object' || !hasSafeMetadataPrototypeChain(entry)) {
        throw new Error('Invalid test-tree directory entry type metadata');
      }
      const name = readIdentityDescriptor(entry, record.name);
      if (record.name.accessor && boundary !== null) boundary();
      verifyScannerEntryDescriptors(record);
      validateTestTreeEntryName(name, seenNames);
      const childPath = join(directory, name);
      validateTestTreePathLength(childPath);
      pathBudget.charge(childPath.length);
      const entryType = validateTestTreeEntryShape(entry, boundary);
      verifyScannerEntryDescriptors(record);
      defineInventoryProperty(validatedEntries, index, {
        __proto__: null, enumerable: true, writable: false, configurable: false,
        value: freezeSnapshot({ __proto__: null, name, childPath,
          directory: entryType.directory, file: entryType.file, symbolicLink: entryType.symbolicLink }),
      });
    }
    for (let index = 0; index < records.length; index++) {
      verifyScannerEntryDescriptors(records[index]);
    }
    freezeSnapshot(validatedEntries);
    for (let index = 0; index < validatedEntries.length; index++) {
      const entryType = validatedEntries[index];
      const { name, childPath } = entryType;
      // Links can conceal test sources outside the examined tree.
      // Treat them as policy violations instead of skipping the target.
      if (entryType.symbolicLink) {
        throw new Error('Symbolic links under tests are not approved');
      }
      if (applyPredicate(mapHas, membership, [childPath])) {
        throw new Error('Duplicate test-tree scan membership path');
      }
      if (entryType.directory) {
        applyPredicate(mapSet, membership, [childPath, 'directory']);
        pending.push({ directory: childPath, depth: depth + 1 });
      } else if (!entryType.file) {
        throw new Error('Special filesystem entries under tests are not approved');
      } else {
        applyPredicate(mapSet, membership, [childPath, 'file']);
        if (depth > 0 && hasExecutionTestSuffix(name)) {
          throw new Error('Nested filesystem test files are not approved');
        }
        if (inspectFile) {
          // Dirent identifies the file type; lstat additionally rejects aliases
          // to the same inode, including otherwise innocuous fixture names.
          const path = childPath;
          const stat = inspectFile(path);
          const originalIdentity = onFile ? captureStatIdentity(stat, 'file', true) : null;
          if (onFile ? originalIdentity === null || originalIdentity.nlink !== 1
            : classifyLinkedFile(stat, true) !== 'accepted') {
            throw new Error('Test-tree regular file must have exactly one hard link');
          }
          if (onFile) {
            applyPredicate(mapSet, capturedIdentities, [path, originalIdentity]);
            onFile(path, stat, originalIdentity);
            // Reject a file swapped while its identity was being recorded.
            const exitStat = inspectFile(path);
            const exitIdentity = captureStatIdentity(exitStat, 'file', true);
            if (exitIdentity === null || exitIdentity.nlink !== originalIdentity.nlink ||
                exitIdentity.dev !== originalIdentity.dev || exitIdentity.ino !== originalIdentity.ino) {
              throw new Error('Test-tree file identity changed during inspection');
            }
          }
        }
      }
    }
    // A directory can be replaced while its entries are being read.
    // Re-check that we examined the same directory inode.
    if (inspectDirectory) {
      const exitMetadata = inspectDirectory(directory);
      const exitIdentity = captureStatIdentity(exitMetadata, 'directory', true);
      if (exitIdentity === null || exitIdentity.dev !== entryIdentity.dev ||
          exitIdentity.ino !== entryIdentity.ino) {
        throw new Error('Test-tree directory identity changed during enumeration');
      }
    }
  }
  const evidence = freezeSnapshot({ __proto__: null, entries: entryBudget.evidence(),
    descriptorChecks: descriptorBudget.evidence(), pathUnits: pathBudget.evidence() });
  verifyScanResourceEvidence(evidence);
  applyPredicate(scanTransactionSet, privateScanMembership, [evidence, membership]);
  applyPredicate(scanTransactionSet, privateScanIdentities, [evidence, capturedIdentities]);
  applyPredicate(privateBaselineAdd, privateEnumeration ? privateNativeScanEvidence : privateExternalScanEvidence, [evidence]);
  return evidence;
}

// Never follow symbolic links or execute directories masquerading as test files.
// The callback makes this rule independently testable without changing the runner.
export function validateTestFileTypes(planned, inspect) {
  const names = snapshotMandatoryTestNames(planned);
  for (let index = 0; index < names.length; index++) {
    const name = names[index];
    const metadata = inspect(name);
    const classification = classifyLinkedFile(metadata);
    if (classification !== 'accepted' && classification !== 'link-count') {
      throw new Error('Test entry is not a regular file: ' + name);
    }
    if (classification === 'link-count') {
      throw new Error('Mandatory test file must have exactly one hard link: ' + name);
    }
  }
}

// Pin the device and inode of every mandatory test file for the suite.
// This detects same-content replacement that HEAD-relative diffs cannot see.
export function captureMandatoryTestIdentities(planned, inspect) {
  const names = snapshotMandatoryTestNames(planned);
  const identities = new IdentityMap();
  for (let index = 0; index < names.length; index++) {
    const name = names[index];
    const stat = inspect(name);
    const identity = captureStatIdentity(stat, 'file');
    if (identity === null) {
      throw new Error('Cannot pin mandatory test file identity: ' + name);
    }
    const { dev, ino, nlink } = identity;
    if (nlink !== 1 || !isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
        dev < 0 || ino <= 0) {
      throw new Error('Cannot pin mandatory test file identity: ' + name);
    }
    applyPredicate(mapSet, identities, [name, freezeSnapshot({ dev, ino })]);
  }
  if (mapSize(identities) === 0 || mapSize(identities) !== names.length) {
    throw new Error('Mandatory test file identity inventory is invalid');
  }
  return identities;
}

export function verifyMandatoryTestIdentities(planned, inspect, identities) {
  const names = snapshotMandatoryTestNames(planned);
  if (!(isIdentityMap(identities)) || mapSize(identities) !== names.length) {
    throw new Error('Mandatory test file identity inventory changed');
  }
  const baseline = prepareExpectedIdentityBaseline(identities);
  for (let index = 0; index < names.length; index++) {
    const name = names[index];
    const expected = applyPredicate(mapGet, baseline.values, [name]);
    const stat = inspect(name);
    reconcileExpectedIdentityBaseline(baseline);
    const identity = captureStatIdentity(stat, 'file');
    reconcileExpectedIdentityBaseline(baseline);
    if (!expected || identity === null) {
      throw new Error('Mandatory test file identity changed: ' + name);
    }
    const { dev, ino, nlink } = identity;
    const expectedDev = expected.dev;
    const expectedIno = expected.ino;
    if (nlink !== 1 || !isSafeIdentityInteger(expectedDev) || !isSafeIdentityInteger(expectedIno) ||
        expectedDev < 0 || expectedIno <= 0 ||
        dev !== expectedDev || ino !== expectedIno) {
      throw new Error('Mandatory test file identity changed: ' + name);
    }
  }
  reconcileExpectedIdentityBaseline(baseline);
}

// The tests directory itself must not redirect discovery through a symlink.
export function validateTestDirectory(metadata) {
  if (!validatePinnedStatPredicates(metadata, 'directory')) {
    throw new Error('Tests root is not a regular directory');
  }
}

// Detect replacement of the entire tests root with another directory inode.
export function captureTestRootIdentity(metadata) {
  const identity = captureStatIdentity(metadata, 'directory');
  if (identity === null) throw new Error('Tests root is not a regular directory');
  const { dev, ino } = identity;
  if (!isSafeIdentityInteger(dev) || !isSafeIdentityInteger(ino) ||
      dev < 0 || ino <= 0) {
    throw new Error('Cannot pin tests root identity');
  }
  return freezeSnapshot({ dev, ino });
}

export function verifyTestRootIdentity(metadata, expected) {
  if (!expected || typeof expected !== 'object' || !hasSafeMetadataPrototypeChain(expected)) {
    throw new Error('Tests root identity changed');
  }
  const baseline = new IdentityMap();
  applyPredicate(mapSet, baseline, ['root', expected]);
  const context = prepareExpectedIdentityBaseline(baseline);
  const reference = applyPredicate(mapGet, context.values, ['root']);
  const identity = captureStatIdentity(metadata, 'directory');
  if (identity === null) throw new Error('Tests root is not a regular directory');
  const expectedDev = reference.dev;
    const expectedIno = reference.ino;
  const { dev, ino } = identity;
  if (!isSafeIdentityInteger(expectedDev) || !isSafeIdentityInteger(expectedIno) ||
      expectedDev < 0 || expectedIno <= 0 || dev !== expectedDev ||
      ino !== expectedIno) {
    throw new Error('Tests root identity changed');
  }
  reconcileExpectedIdentityBaseline(context);
}

// Compare working test sources with the checked-out commit, including staged
// and unstaged edits. Status 1 (drift) and Git failures both fail closed.
export function verifyCleanTestSources(result) {
  if (!result || result.error || result.signal || result.status !== 0) {
    throw new Error('Tracked test sources differ from checkout HEAD or Git check failed');
  }
}

// Pin HEAD at suite start: otherwise a test could move HEAD and make
// a later HEAD-relative clean-tree comparison falsely appear valid.
export function verifyCheckoutHead(expected, observed) {
  if (!/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/.test(expected ?? '') ||
      expected !== observed) {
    throw new Error('Git checkout HEAD changed or is not a valid commit identity');
  }
}

function readCheckoutHead() {
  const result = spawnSync('git', ['rev-parse', '--verify', 'HEAD'], {
    cwd: process.cwd(),
    encoding: 'utf8',
    timeout: 5000,
    killSignal: 'SIGKILL',
  });
  if (result.error || result.signal || result.status !== 0) {
    throw new Error('Cannot verify Git checkout HEAD');
  }
  const sha = result.stdout.trim();
  if (!/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/.test(sha)) {
    throw new Error('Invalid Git checkout HEAD identity');
  }
  return sha;
}

function checkTestSourceIntegrity(
  expectedHead, dependencyIdentities = null, securityIdentities = null,
  directoryIdentities = null
) {
  verifyCheckoutHead(expectedHead, readCheckoutHead());
  verifyCleanTestSources(spawnSync('git',
    ['diff', 'HEAD', '--quiet', '--', ...TEST_INTEGRITY_PATHS], {
      cwd: process.cwd(),
      stdio: 'ignore',
      timeout: 5000,
      killSignal: 'SIGKILL',
    }));
  verifyNoUntrackedSecuritySources(execFileSync('git',
    ['ls-files', '--others', '--directory', '-z', '--', ...SECURITY_SOURCE_PATHS], {
      cwd: process.cwd(),
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe'],
    }));
  checkTrackedSecuritySourceTypes(securityIdentities);
  if (directoryIdentities) {
    verifySecurityDirectoryIdentities((path) =>
      lstatSync(resolve(path)), directoryIdentities);
  }
  validateDependencyManifestTypes((path) => lstatSync(resolve(path)));
  if (dependencyIdentities) {
    verifyDependencyManifestIdentities((path) =>
      lstatSync(resolve(path)), dependencyIdentities);
  }
}

// Fixed synthetic inputs only: never expose private maps, records or trust tokens.
export function measurePrivateBaselineIsolation() {
  const results = [];
  for (const size of [100, 1000, 4000]) {
    const source = new IdentityMap();
    const planned = [];
    for (let index = 0; index < size; index++) {
      const name = 'synthetic-' + index + '.test.mjs';
      planned.push({ name });
      applyPredicate(mapSet, source, [name, { dev: 5, ino: index + 1 }]);
    }
    const start = process.hrtime.bigint();
    const sealed = sealRunnerBaseline(source);
    const issued = process.hrtime.bigint();
    // Alter every public source record after issuance.
    for (let index = 0; index < size; index++) {
      applyPredicate(mapGet, source, [planned[index].name]).ino = size + index + 1;
    }
    const mutated = process.hrtime.bigint();
    let inspections = 0;
    verifyMandatoryTestIdentities(planned, () => {
      inspections++;
      return { dev: 5, ino: inspections, nlink: 1,
        isFile: () => true, isSymbolicLink: () => false };
    }, sealed);
    const verified = process.hrtime.bigint();
    let rejected = false;
    try {
      verifyMandatoryTestIdentities(planned, () => ({
        dev: 5, ino: size + 1, nlink: 1,
        isFile: () => true, isSymbolicLink: () => false,
      }), sealed);
    } catch (error) {
      if (error.message !== 'Mandatory test file identity changed: synthetic-0.test.mjs') throw error;
      rejected = true;
    }
    if (!rejected || inspections !== size) throw new Error('Private baseline isolation probe failed');
    results.push(freezeSnapshot({ size, inspections, rejected,
      issuanceMs: Number(issued - start) / 1e6,
      mutationMs: Number(mutated - issued) / 1e6,
      verificationMs: Number(verified - mutated) / 1e6 }));
  }
  return freezeSnapshot(results);
}

// Repeat the fixed probe; report scalar samples rather than a timing threshold.
export function measureRepeatedPrivateBaselineIsolation() {
  const samples = [];
  for (let trial = 0; trial < 3; trial++) {
    samples.push(measurePrivateBaselineIsolation());
  }
  return freezeSnapshot(samples);
}

// Summarize fixed diagnostic trials without exposing private identity state.
export function summarizePrivateBaselinePerformance() {
  const trials = measureRepeatedPrivateBaselineIsolation();
  const summaries = [];
  for (let index = 0; index < 3; index++) {
    const size = trials[0][index].size;
    const summarize = key => {
      const samples = [trials[0][index][key], trials[1][index][key], trials[2][index][key]];
      samples.sort((a, b) => a - b);
      return freezeSnapshot({ min: samples[0], median: samples[1], max: samples[2] });
    };
    const issuanceMs = summarize('issuanceMs');
    const mutationMs = summarize('mutationMs');
    const verificationMs = summarize('verificationMs');
    summaries.push(freezeSnapshot({ size, trials: 3, issuanceMs, mutationMs, verificationMs,
      verificationMedianUsPerIdentity: verificationMs.median * 1000 / size }));
  }
  return freezeSnapshot({ trials, summaries: freezeSnapshot(summaries) });
}

// Fixed native fixtures only; callers cannot supply a reader, path or observer.
export function measureNativeScannerIsolation() {
  const root = mkdtempSync(join(realpathSync(tmpdir()), 'palaco-native-scan-'));
  const samples = [];
  try {
    let created = 0;
    for (const size of [100, 1000, 4000]) {
      for (; created < size; created++) {
        writeFileSync(join(root, 'fixture-' + created + '.json'), '', { flag: 'wx' });
      }
      const directories = new IdentityMap();
      const files = new IdentityMap();
      const start = process.hrtime.bigint();
      const transaction = createScanResourceTransaction();
      const evidence = executeScanResourceTransaction(transaction, root, readPrivateScannerEntries, lstatSync, lstatSync,
        (path, _metadata, identity) => recordCapturedTestTreeDirectoryIdentity(directories, path, identity),
        (path, _metadata, identity) => recordCapturedTestTreeFileIdentity(files, path, identity));
      verifyNativeExecutionEvidence(transaction, root, directories, files, evidence);
      const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
      if (mapSize(files) !== size || mapSize(directories) !== 1) {
        throw new Error('Native scanner fixture inventory mismatch');
      }
      let externalBudgetRejected = false;
      if (size === 4000) {
        try {
          validateNestedFilesystemTests(root, path => readdirSync(path, { withFileTypes: true }));
        } catch (error) {
          if (error.message !== 'Test-tree enumeration descriptor reconciliation budget exceeded') throw error;
          externalBudgetRejected = true;
        }
        if (!externalBudgetRejected) throw new Error('External scanner unexpectedly bypassed reconciliation budget');
      }
      samples.push(freezeSnapshot({ size, files: mapSize(files), directories: mapSize(directories),
        elapsedMs, externalBudgetRejected }));
    }
    return freezeSnapshot(samples);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// Fixed native trials; report descriptive statistics without timing thresholds.
export function summarizeNativeScannerPerformance() {
  const trials = [];
  for (let trial = 0; trial < 3; trial++) trials.push(measureNativeScannerIsolation());
  const summaries = [];
  for (let index = 0; index < 3; index++) {
    const size = trials[0][index].size;
    const durations = [trials[0][index].elapsedMs, trials[1][index].elapsedMs,
      trials[2][index].elapsedMs].sort((a, b) => a - b);
    summaries.push(freezeSnapshot({ size, trials: 3,
      minMs: durations[0], medianMs: durations[1], maxMs: durations[2],
      medianUsPerFile: durations[1] * 1000 / size }));
  }
  return freezeSnapshot({ trials: freezeSnapshot(trials), summaries: freezeSnapshot(summaries) });
}

// Compare fixed diagnostic workloads without asserting equivalent scope or an SLA.
export function summarizeCombinedScannerEvidence() {
  const baseline = summarizePrivateBaselinePerformance();
  const native = summarizeNativeScannerPerformance();
  const comparisons = [];
  if (baseline.summaries.length !== 3 || native.summaries.length !== 3) {
    throw new Error('Performance evidence inventory mismatch');
  }
  for (let index = 0; index < 3; index++) {
    const b = baseline.summaries[index];
    const n = native.summaries[index];
    const size = [100, 1000, 4000][index];
    if (b.size !== size || n.size !== size || b.trials !== 3 || n.trials !== 3) {
      throw new Error('Performance evidence scale mismatch');
    }
    const baselineUs = b.verificationMedianUsPerIdentity;
    const nativeUs = n.medianUsPerFile;
    if (!isSafeIdentityInteger(size) ||
        !Number.isFinite(baselineUs) || baselineUs < 0 ||
        !Number.isFinite(nativeUs) || nativeUs < 0) {
      throw new Error('Invalid normalized performance evidence');
    }
    comparisons.push(freezeSnapshot({ size, baselineUsPerIdentity: baselineUs,
      nativeUsPerFile: nativeUs }));
  }
  return freezeSnapshot({ baseline, native, comparisons: freezeSnapshot(comparisons) });
}

export function main() {
  let planned;
  let checkoutHead;
  let pinnedIdentities;
  let pinnedDependencyIdentities;
  let pinnedSecurityIdentities;
  let pinnedSecurityDirectories;
  let pinnedTestRoot;
  let pinnedTestDirectories;
  let pinnedTestFiles;
  try {
    validateTestDirectory(lstatSync(resolve('tests')));
    planned = planTestFiles(readdirSync(resolve('tests')));
    const treeSnapshot = checkTestInventory(planned);
    pinnedTestDirectories = treeSnapshot.directories;
    pinnedTestFiles = treeSnapshot.files;
    pinnedTestRoot = captureTestRootIdentity(lstatSync(resolve('tests')));
    pinnedIdentities = sealRunnerBaseline(captureMandatoryTestIdentities(planned,
      (name) => lstatSync(resolve('tests', name))));
    checkoutHead = readCheckoutHead();
    checkTestSourceIntegrity(checkoutHead);
    pinnedDependencyIdentities = sealRunnerBaseline(captureDependencyManifestIdentities(
      (path) => lstatSync(resolve(path))));
    pinnedSecurityIdentities = sealRunnerBaseline(captureSecuritySourceIdentities(
      readTrackedSecurityPaths(), (path) => lstatSync(resolve(path))));
    pinnedSecurityDirectories = sealRunnerBaseline(captureSecurityDirectoryIdentities(
      (path) => lstatSync(resolve(path))));
  } catch (error) {
    console.error('Test discovery FAILED:', error.message);
    return 2;
  }
  console.log('Required test files:', planned.length);
  for (const { name, args } of planned) {
    try {
      checkTestInventory(planned, pinnedIdentities, pinnedTestRoot, pinnedTestDirectories, pinnedTestFiles);
      checkTestSourceIntegrity(checkoutHead, pinnedDependencyIdentities, pinnedSecurityIdentities, pinnedSecurityDirectories);
    } catch (error) {
      console.error('Test integrity FAILED before execution:', error.message);
      return 1;
    }
    console.log('RUN TEST FILE:', name);
    const result = spawnSync(process.execPath, args, {
      cwd: process.cwd(),
      stdio: 'inherit',
      timeout: TEST_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    });
    if (result.error || result.signal || result.status !== 0) {
      console.error('TEST FILE FAILED:', name,
        'status=' + String(result.status),
        'signal=' + String(result.signal),
        'error=' + (result.error?.code ?? 'none'));
      return 1;
    }
    try {
      checkTestInventory(planned, pinnedIdentities, pinnedTestRoot, pinnedTestDirectories, pinnedTestFiles);
      checkTestSourceIntegrity(checkoutHead, pinnedDependencyIdentities, pinnedSecurityIdentities, pinnedSecurityDirectories);
    } catch (error) {
      console.error('Test integrity FAILED after execution:', name, error.message);
      return 1;
    }
    console.log('PASS TEST FILE:', name);
  }
  try {
    checkTestInventory(planned, pinnedIdentities, pinnedTestRoot, pinnedTestDirectories, pinnedTestFiles);
    checkTestSourceIntegrity(checkoutHead, pinnedDependencyIdentities, pinnedSecurityIdentities, pinnedSecurityDirectories);
    verifyCheckoutHead(checkoutHead, readCheckoutHead());
  } catch (error) {
    console.error('Final Git checkout identity FAILED:', error.message);
    return 1;
  }
  console.log('All required JS and TS test files PASS:', planned.length);
  return 0;
}

if (process.argv[1] &&
    import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main();
}
