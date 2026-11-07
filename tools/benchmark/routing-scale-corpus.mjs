// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { routingCorpus } from './routing-workload.mjs';
import { routingScaleCount } from './routing-scale-policy.mjs';
import { routingSustainedPrivateValues } from './routing-sustained-fixture.mjs';

/** Owned fixtures are data, not a copy of the framework's registry validation or discovery. */
export function routingScaleCorpus(fixture, size) {
  routingScaleCount(size);
  const application = routingCorpus(fixture),
    operation = application.registry.operations[0],
    tenants = new Map();
  for (let index = 0; index < size; index++) {
    const first = index === 0,
      last = size > 1 && index === size - 1;
    const tenantId = first
      ? fixture.tenant
      : last
        ? fixture.otherTenant
        : 'scale-tenant-' + String(index).padStart(5, '0');
    assert.equal(tenants.has(tenantId), false);
    tenants.set(tenantId, {
      row: first ? fixture.row : last ? fixture.otherRow : 'scale-owned-row-' + index,
      multiplier: last ? 3 : 2,
    });
  }
  const content = {
    schemaVersion: '1.1.0',
    operations: [operation],
    implementations: [
      { id: 'private-scale-implementation', kind: 'handler', handlerKey: 'calculate' },
    ],
    bindings: [...tenants.keys()].map((tenantId) => ({
      tenantId,
      operationId: operation.id,
      implementationId: 'private-scale-implementation',
      enabled: true,
    })),
  };
  const registry = {
    ...content,
    revision: 'routing-scale-' + size,
    activationGeneration: 7,
    activatedAt: '2026-01-01T00:00:00.000Z',
    contentChecksum: 'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex'),
  };
  let intermediate = 0;
  return {
    registry,
    tenants,
    operation,
    handlers: {
      calculate(context) {
        // Measured first/last actors execute the original shared application callbacks.
        if (context.auth.tenantId === fixture.tenant) return application.handlers.north(context);
        if (size > 1 && context.auth.tenantId === fixture.otherTenant)
          return application.handlers.south(context);
        const owner = tenants.get(context.auth.tenantId);
        assert.ok(owner, 'The application callback requires a bound authenticated tenant');
        intermediate++;
        return context.params.id === owner.row
          ? { found: true, total: context.body.amount * owner.multiplier }
          : { found: false, total: 0 };
      },
    },
    stats: () => ({ ...application.stats(), intermediate }),
  };
}

export function assertScaleHandlerDelta(before, after, size, successes) {
  routingScaleCount(size);
  assert.deepEqual(after, {
    ...before,
    north: before.north + successes[0] + (size === 1 ? successes[1] : 0),
    south: before.south + (size === 1 ? 0 : successes[1]),
  });
}

/** Keep the intermediate owner-row family out of every retained export. */
export function routingScalePrivateValues(fixture) {
  return [...routingSustainedPrivateValues(fixture), 'scale-owned-row-'];
}
