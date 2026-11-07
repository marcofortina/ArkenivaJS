// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { startupCases, startupCorpus, startupDatasetMetadata } from '../routing-startup-policy.mjs';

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
