// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { createRequire } from 'node:module';
import { observeStartupRouterCompilation } from '../routing-startup-compiler.mjs';
import { startupCases, startupCorpus, startupDatasetMetadata } from '../routing-startup-policy.mjs';
import {
  captureStartupMemory,
  startupMemoryFields,
  summarizeStartupMemory,
} from '../routing-startup-memory.mjs';

const fromFastify = createRequire(createRequire(import.meta.url).resolve('fastify')),
  Router = fromFastify('find-my-way');

test('Startup compiler observation counts actual upstream installations and duplicate-route rejection', () => {
  const router = Router(),
    handler = () => {},
    observer = observeStartupRouterCompilation(),
    before = observer.snapshot();
  try {
    assert.equal(before.attempted, 0);
    assert.equal(router.on('GET', '/owned-compiler-control', handler), undefined);
    assert.equal(router.find('GET', '/owned-compiler-control').handler, handler);
    assert.throws(() => router.on('GET', '/owned-compiler-control', handler));
    const actual = observer.snapshot();
    assert.equal(actual.attempted, 2);
    assert.equal(actual.compiled, 1);
    assert.equal(actual.rejected, 1);
    assert.equal(actual.version, '9.10.0');
    assert.ok(Object.isFrozen(actual));
    assert.equal(before.attempted, 0);
  } finally {
    observer.restore();
  }
  assert.equal(observer.isRestored(), true);
  observer.restore();
});

test('Startup compiler observation preserves the receiver, argument identity, return and thrown value', (t) => {
  const router = Router(),
    args = [{ owned: true }, 'owned-path', () => {}],
    result = Object.freeze({ returned: true }),
    failure = new Error('Owned compiler fault');
  let throwing = false;
  t.mock.method(Router.prototype, '_on', function (...observed) {
    assert.equal(this, router);
    assert.equal(observed.length, args.length);
    for (let index = 0; index < args.length; index++) assert.equal(observed[index], args[index]);
    if (throwing) throw failure;
    return result;
  });
  const observer = observeStartupRouterCompilation();
  try {
    assert.equal(Reflect.apply(router._on, router, args), result);
    throwing = true;
    assert.throws(
      () => Reflect.apply(router._on, router, args),
      (error) => error === failure,
    );
    const actual = observer.snapshot();
    assert.equal(actual.attempted, 2);
    assert.equal(actual.compiled, 1);
    assert.equal(actual.rejected, 1);
  } finally {
    observer.restore();
    t.mock.restoreAll();
  }
});

test('Startup compiler observation refuses a second owner and never overwrites a foreign replacement', () => {
  const original = Object.getOwnPropertyDescriptor(Router.prototype, '_on'),
    observer = observeStartupRouterCompilation(),
    owned = Object.getOwnPropertyDescriptor(Router.prototype, '_on'),
    foreign = () => {};
  try {
    assert.throws(() => observeStartupRouterCompilation());
    Object.defineProperty(Router.prototype, '_on', { ...owned, value: foreign });
    assert.throws(() => observer.snapshot());
    assert.throws(() => observer.restore());
    assert.equal(Router.prototype._on, foreign);
  } finally {
    Object.defineProperty(Router.prototype, '_on', owned);
    observer.restore();
  }
  assert.deepEqual(Object.getOwnPropertyDescriptor(Router.prototype, '_on'), original);
});

const fixture = {
  issuer: 'http://127.0.0.1:1/',
  tenant: 'first',
  otherTenant: 'last',
  emptyTenant: 'empty',
  privateKeyFile: '/unused-key',
  certificateFile: '/unused-cert',
  ca: 'unused-public-ca',
  row: 'first-row',
  otherRow: 'last-row',
};
const checksum = (registry) =>
  'sha256:' +
  createHash('sha256')
    .update(
      canonicalize(
        Object.fromEntries(
          ['schemaVersion', 'operations', 'implementations', 'bindings'].map((name) => [
            name,
            registry[name],
          ]),
        ),
      ),
    )
    .digest('hex');

test('Startup semantic corruptions retain valid checksums so rejection cannot pass for the wrong corruption', () => {
  for (const scenario of startupCases) {
    const corpus = startupCorpus(fixture, scenario),
      registry = corpus.registry,
      metadata = startupDatasetMetadata(corpus);
    assert.equal(registry.contentChecksum === checksum(registry), scenario.snapshot !== 'checksum');
    assert.equal(metadata.operationCount, 1);
    assert.equal(metadata.measuredCompiledRouteCount, null);
    assert.equal(metadata.jsonBytes, Buffer.byteLength(JSON.stringify(registry)));
    assert.equal(
      metadata.bindingCount,
      scenario.snapshot === 'duplicate-binding' ? 101 : scenario.bindings,
    );
    assert.equal(metadata.uniqueBindingCount, scenario.bindings);
    if (scenario.snapshot === 'duplicate-binding')
      assert.deepEqual(registry.bindings.at(-1), registry.bindings[0]);
    if (scenario.snapshot === 'unknown-implementation')
      assert.equal(
        registry.implementations.some((row) => row.id === registry.bindings[0].implementationId),
        false,
      );
  }
});

test('Startup accepts only reviewed finite cases and never allocates for arbitrary or native-invalid policy', () => {
  let accesses = 0;
  const untouched = new Proxy(
    {},
    {
      get() {
        accesses++;
        throw new Error('Fixture access is forbidden');
      },
    },
  );
  for (const scenario of [
    { mode: 'BASELINE', bindings: 100, snapshot: 'checksum' },
    { mode: 'FRAMEWORK', bindings: 100000000, snapshot: 'valid' },
    { mode: 'FRAMEWORK', bindings: '100', snapshot: 'valid' },
    { mode: 'FRAMEWORK', bindings: 1, snapshot: 'unknown-implementation' },
    { mode: 'FRAMEWORK', bindings: 100, snapshot: 'valid', extra: true },
  ])
    assert.throws(() => startupCorpus(untouched, scenario));
  assert.equal(accesses, 0);
  assert.equal(startupCases.length, 9);
  assert.equal(Object.isFrozen(startupCases), true);
  assert.ok(startupCases.every(Object.isFrozen));
});

const memory = (bytes) => Object.fromEntries(startupMemoryFields.map((field) => [field, bytes]));
const memoryRows = () =>
  startupCases.map((scenario) => ({
    scenario,
    accepted: true,
    cleanupComplete: true,
    nodeVersion: 'v24.22.1',
    gitSha: 'a'.repeat(40),
    workingTreeDirty: false,
    sourceFilesSha256: { 'owned-source.mjs': 'b'.repeat(64) },
    memoryEndpoints: {
      beforeDataset: memory(100000),
      afterDataset: memory(100000 + scenario.bindings * 70),
      afterConfiguration: memory(105000 + scenario.bindings * 80),
      afterReady: scenario.snapshot === 'valid' ? memory(110000 + scenario.bindings * 100) : null,
      afterFirstResponse:
        scenario.snapshot === 'valid' ? memory(111000 + scenario.bindings * 100) : null,
      afterCleanup: memory(100000),
    },
  }));

test('Startup memory retains signed matched size differences without claiming retained objects or overhead', () => {
  const rows = memoryRows(),
    before = structuredClone(rows),
    summary = summarizeStartupMemory(rows);
  assert.deepEqual(rows, before);
  assert.equal(summary.comparisons.length, 4);
  for (const row of summary.comparisons) {
    assert.equal(row.additionalBindings, row.bindings - 1);
    for (const field of startupMemoryFields) {
      assert.equal(row.byteDifferences[field].referenceActivation, 10030);
      assert.equal(row.byteDifferences[field].currentActivation, 10000 + row.bindings * 30);
      assert.equal(row.byteDifferences[field].per1000AdditionalBindings, 30000);
    }
  }
  const larger = rows.find(
    (row) => row.scenario.mode === 'FRAMEWORK' && row.scenario.bindings === 10000,
  );
  larger.memoryEndpoints.afterReady = memory(1);
  const negative = summarizeStartupMemory(rows).comparisons.at(-1);
  assert.ok(negative.byteDifferences.heapUsed.additionalActivation < 0);
  assert.ok(negative.byteDifferences.heapUsed.per1000AdditionalBindings < 0);
  assert.equal(summary.forcedGc, false);
  assert.equal(summary.retainedObjectAttribution, null);
  assert.equal(summary.frameworkMinusNativeOverhead, null);
  assert.equal(summary.confidenceInterval, null);
  assert.equal(summary.sampleCountPerSizeAndMode, 1);
  assert.equal(summary.releaseGate, false);
});

test('Startup memory rejects incomplete, duplicated, failed or mismatched process evidence', () => {
  for (const corrupt of [
    (rows) => rows.pop(),
    (rows) => (rows[1] = structuredClone(rows[0])),
    (rows) => (rows[1].accepted = false),
    (rows) => (rows[1].cleanupComplete = false),
    (rows) => (rows[1].nodeVersion = 'v26.12.1'),
    (rows) => (rows[1].gitSha = 'c'.repeat(40)),
    (rows) => (rows[1].workingTreeDirty = true),
    (rows) => (rows[1].sourceFilesSha256['owned-source.mjs'] = 'c'.repeat(64)),
    (rows) => (rows[1].scenario = { ...rows[1].scenario, bindings: 1000 }),
    (rows) => (rows[1].memoryEndpoints.afterReady = null),
    (rows) => (rows.at(-1).memoryEndpoints.afterReady = memory(1)),
    (rows) => (rows[1].memoryEndpoints.afterCleanup.heapUsed = NaN),
    (rows) => (rows[1].memoryEndpoints.afterReady.rss = -1),
    (rows) => (rows[1].memoryEndpoints.afterReady.external = 1.5),
    (rows) => (rows[1].memoryEndpoints.afterReady.extra = 1),
  ]) {
    const rows = memoryRows();
    corrupt(rows);
    assert.throws(() => summarizeStartupMemory(rows));
  }
});

test('Startup captures actual finite process byte counters without enabling forced GC', () => {
  const observed = captureStartupMemory();
  assert.deepEqual(Object.keys(observed).sort(), [...startupMemoryFields].sort());
  for (const bytes of Object.values(observed)) assert.ok(Number.isSafeInteger(bytes) && bytes >= 0);
  assert.ok(observed.rss > 0);
  assert.ok(observed.heapUsed > 0);
});
