// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { routingScaleCount, routingScalePlan } from '../routing-scale-policy.mjs';
import { routingScaleCorpus, assertScaleHandlerDelta } from '../routing-scale-corpus.mjs';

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

test('Scale catalogs contain exactly the requested genuine unique tenant-operation bindings', () => {
  for (const size of [1, 100, 10000]) {
    const { registry, tenants } = routingScaleCorpus(fixture, size);
    assert.equal(registry.bindings.length, size);
    assert.equal(tenants.size, size);
    assert.equal(registry.operations.length, 1);
    assert.equal(registry.implementations.length, 1);
    assert.equal(
      new Set(registry.bindings.map((row) => JSON.stringify([row.tenantId, row.operationId]))).size,
      size,
    );
    assert.equal(registry.bindings[0].tenantId, fixture.tenant);
    assert.equal(
      registry.bindings.at(-1).tenantId,
      size === 1 ? fixture.tenant : fixture.otherTenant,
    );
    assert.equal(
      registry.bindings.some((row) => row.tenantId === fixture.otherTenant),
      size > 1,
    );
    assert.ok(
      registry.bindings.every(
        (row) => tenants.has(row.tenantId) && row.operationId === 'orders.calculate' && row.enabled,
      ),
    );
    const content = Object.fromEntries(
      ['schemaVersion', 'operations', 'implementations', 'bindings'].map((key) => [
        key,
        registry[key],
      ]),
    );
    assert.equal(
      registry.contentChecksum,
      'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex'),
    );
    if (size > 1) assert.equal(tenants.get(fixture.otherTenant).multiplier, 3);
  }
});

test('Scale refuses arbitrary, fractional, coerced or unbounded catalogs before fixture access', () => {
  let accesses = 0;
  const untouched = new Proxy(
    {},
    {
      get() {
        accesses++;
        throw new Error('Unexpected fixture access');
      },
    },
  );
  for (const value of [undefined, null, 0, 2, 99, 10001, 1000000000, Infinity, NaN, 1.1, '100']) {
    assert.throws(() => routingScaleCount(value));
    assert.throws(() => routingScaleCorpus(untouched, value));
  }
  assert.equal(accesses, 0);
  for (const value of ['2', '0100', '100.0', '10001'])
    assert.throws(() =>
      routingScalePlan(['--verify', '--output', '/private/unused', '--bindings', value]),
    );
  assert.throws(() =>
    routingScalePlan([
      '--verify',
      '--output',
      '/private/unused',
      '--bindings',
      '1',
      '--bindings',
      '100',
    ]),
  );
  assert.throws(() =>
    routingScalePlan(['--measure', '--output', '/private/unused', '--bindings', '100']),
  );
  const plan = routingScalePlan([
    '--measure',
    '--output',
    '/private/unused',
    '--bindings',
    '10000',
    '--rate',
    '5',
    '--concurrency',
    '1',
  ]);
  assert.deepEqual(
    [plan.bindings, plan.scenario, plan.warmupSeconds, plan.measuredSeconds],
    [10000, 'local-dispatch', 60, 180],
  );
});

test('One binding aggregates both scheduled slots into one actor without hiding a foreign callback', () => {
  const before = { north: 2, south: 0, status: 0, denied: 0, intermediate: 0 };
  assertScaleHandlerDelta(before, { ...before, north: 7 }, 1, [2, 3]);
  assertScaleHandlerDelta(before, { ...before, north: 4, south: 3 }, 100, [2, 3]);
  for (const after of [
    { ...before, north: 6 },
    { ...before, north: 4, south: 3 },
    { ...before, north: 7, intermediate: 1 },
  ])
    assert.throws(() => assertScaleHandlerDelta(before, after, 1, [2, 3]));
});
