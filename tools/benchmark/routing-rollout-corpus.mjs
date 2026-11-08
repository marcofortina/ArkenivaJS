// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';

export const rolloutActionPath = '/api/rollout/action';
export const rolloutHoldPath = '/api/rollout/hold';

/** The operator's activated snapshot, never child-reported metadata, is the acceptance oracle. */
export function assertRoutingRolloutSnapshot(actual, expected) {
  assert.equal(actual.revision, expected.revision);
  assert.equal(actual.activationGeneration, expected.activationGeneration);
  assert.equal(actual.contentChecksum, expected.contentChecksum);
}

/** Every generation uses exactly the same deployed schemas and allowlisted handler catalog. */
export function routingRolloutSnapshot(fixture, generation) {
  assert.ok([1, 2, 3].includes(generation));
  const operation = {
    id: 'rollout.action',
    method: 'POST',
    path: rolloutActionPath,
    label: 'Run an approved action',
    schemas: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['amount'],
        properties: {
          amount: { type: 'integer', minimum: 0, maximum: 1000 },
          tenantHint: { type: 'string', maxLength: 128 },
          implementationHint: { type: 'string', maxLength: 128 },
        },
      },
      response: {
        type: 'object',
        additionalProperties: false,
        required: ['version', 'ownerSlot', 'total'],
        properties: {
          version: { type: 'integer', enum: [1, 2] },
          ownerSlot: { type: 'integer', minimum: 0, maximum: 2 },
          total: { type: 'integer', minimum: 0, maximum: 3000 },
        },
      },
    },
    policy: { requiredScopes: ['orders:write'] },
    maxConcurrency: 32,
    maxBodyBytes: 4096,
    maxResponseBytes: 4096,
    timeoutMs: 5000,
  };
  const operations = [
      operation,
      {
        ...operation,
        id: 'rollout.hold',
        path: rolloutHoldPath,
        label: 'Drain an approved action',
      },
    ],
    implementations = ['v1', 'v2', 'hold'].map((name) => ({
      id: 'rollout-implementation-' + name,
      kind: 'handler',
      handlerKey: name,
    })),
    bindings = [
      {
        tenantId: fixture.tenant,
        operationId: operation.id,
        implementationId: implementations[0].id,
        enabled: true,
      },
      {
        tenantId: fixture.otherTenant,
        operationId: operation.id,
        implementationId: implementations[generation === 1 ? 0 : 1].id,
        enabled: generation !== 3,
      },
      {
        tenantId: fixture.tenant,
        operationId: 'rollout.hold',
        implementationId: implementations[2].id,
        enabled: true,
      },
    ];
  if (generation >= 2)
    bindings.push({
      tenantId: fixture.emptyTenant,
      operationId: operation.id,
      implementationId: implementations[0].id,
      enabled: true,
    });
  const content = { schemaVersion: '1.1.0', operations, implementations, bindings };
  return {
    ...content,
    revision: 'rollout-r' + generation,
    activationGeneration: generation,
    activatedAt: new Date().toISOString(),
    contentChecksum: 'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex'),
  };
}

export function routingRolloutFacts(snapshot) {
  return {
    revision: snapshot.revision,
    activationGeneration: snapshot.activationGeneration,
    contentChecksum: snapshot.contentChecksum,
    jsonBytes: Buffer.byteLength(JSON.stringify(snapshot)),
    operations: snapshot.operations.length,
    implementations: snapshot.implementations.length,
    bindings: snapshot.bindings.length,
    tenants: new Set(snapshot.bindings.map((binding) => binding.tenantId)).size,
    bootstrapCatalogSha256: createHash('sha256')
      .update(
        canonicalize({
          operations: snapshot.operations,
          implementations: snapshot.implementations,
        }),
      )
      .digest('hex'),
  };
}
