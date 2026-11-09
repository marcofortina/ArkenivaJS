// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixture, registry } from '../../packages/tenant-routing/dist-test/http-fixture.js';

test('Tenant catalog metadata preserves its snapshot, trusted identity and closed application boundary', async () => {
  const f = await fixture();
  const service = f.service;
  let tenant;
  try {
    const snapshot = registry();
    const before = service.stats();
    assert.equal(service.api.revision(), snapshot.revision);
    const operations = service.api.operations();
    assert.deepEqual(operations, snapshot.operations.map((operation) => operation.id).sort());
    assert.ok(Object.isFrozen(operations));
    assert.throws(() => operations.push('forged.operation'), TypeError);
    tenant = await f.tenant();
    const selected = service.api.resolve('orders.read', tenant);
    assert.deepEqual(selected, {
      operationId: 'orders.read',
      implementationId: 'north-orders',
      revision: snapshot.revision,
      activationGeneration: snapshot.activationGeneration,
      kind: 'handler',
    });
    assert.ok(Object.isFrozen(selected));
    assert.equal(service.api.resolve('missing.operation', tenant), null);
    let reads = 0;
    const executable = Object.defineProperty({}, 'identity', {
      get() {
        reads++;
        throw new Error('Caller identity accessors must not execute');
      },
    });
    const proxy = new Proxy(tenant, {
      getOwnPropertyDescriptor() {
        reads++;
        throw new Error('Caller identity traps must not execute');
      },
    });
    for (const forged of [
      undefined,
      null,
      0,
      'north',
      [],
      {},
      { identity: null },
      { ...tenant },
      Object.create(tenant),
      executable,
      proxy,
    ])
      assert.throws(() => service.api.resolve('orders.read', forged), {
        code: 'EK_AUTH_REQUIRED',
      });
    assert.equal(reads, 0);
    assert.deepEqual(service.stats(), before);
  } finally {
    await f.close();
  }
  for (const read of [
    () => service.api.revision(),
    () => service.api.operations(),
    () => service.api.resolve('orders.read', tenant),
  ])
    assert.throws(read, { code: 'EK_RESOURCE_CLOSED' });
});
