// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { routingScaleCorpus } from './routing-scale-corpus.mjs';

export const startupCases = Object.freeze([
  ...[1, 100, 10000].flatMap((bindings) =>
    ['BASELINE', 'FRAMEWORK'].map((mode) => Object.freeze({ mode, bindings, snapshot: 'valid' })),
  ),
  ...['checksum', 'duplicate-binding', 'unknown-implementation'].map((snapshot) =>
    Object.freeze({ mode: 'FRAMEWORK', bindings: 100, snapshot }),
  ),
]);

export function assertStartupCase(value) {
  assert.ok(value && typeof value === 'object');
  assert.deepEqual(Object.keys(value).sort(), ['bindings', 'mode', 'snapshot']);
  assert.ok(
    startupCases.some(
      (item) =>
        item.mode === value.mode &&
        item.bindings === value.bindings &&
        item.snapshot === value.snapshot,
    ),
    'Select one reviewed finite startup case',
  );
}

/** Corrupt owned fixture data only; the public plugin remains the actual validator. */
export function startupCorpus(fixture, scenario) {
  assertStartupCase(scenario);
  const corpus = routingScaleCorpus(fixture, scenario.bindings),
    registry = corpus.registry;
  if (scenario.snapshot === 'checksum') registry.contentChecksum = 'sha256:' + '0'.repeat(64);
  else if (scenario.snapshot !== 'valid') {
    if (scenario.snapshot === 'duplicate-binding')
      registry.bindings.push({ ...registry.bindings[0] });
    else registry.bindings[0].implementationId = 'unregistered-startup-handler';
    const content = Object.fromEntries(
      ['schemaVersion', 'operations', 'implementations', 'bindings'].map((key) => [
        key,
        registry[key],
      ]),
    );
    registry.contentChecksum =
      'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex');
  }
  return corpus;
}

export function startupDatasetMetadata(corpus) {
  const registry = corpus.registry;
  return {
    jsonBytes: Buffer.byteLength(JSON.stringify(registry)),
    operationCount: registry.operations.length,
    implementationCount: registry.implementations.length,
    tenantCount: new Set(registry.bindings.map((row) => row.tenantId)).size,
    bindingCount: registry.bindings.length,
    uniqueBindingCount: new Set(
      registry.bindings.map((row) => JSON.stringify([row.tenantId, row.operationId])),
    ).size,
    revision: registry.revision,
    activationGeneration: registry.activationGeneration,
    measuredCompiledRouteCount: null,
  };
}
