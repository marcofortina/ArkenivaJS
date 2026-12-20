// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { graphqlRequest } from './graphql-workload.mjs';
import { loaderOperations, loaderQuery } from './graphql-loader-workload.mjs';

const execution = new WeakMap();
const order = (fixture, tenantId, id) => ({
  id: String(id),
  tenantId,
  description: fixture.privateMarker + ':' + id,
});
const customer = (fixture, tenantId, id) => ({
  id: String(id),
  tenantId,
  name: fixture.marker + ':' + id,
  orders: [order(fixture, tenantId, id)],
});
export const expectedLoaderBody = (fixture, tenantId) =>
  JSON.stringify({
    data: {
      customers: Array.from({ length: 100 }, (_value, index) =>
        customer(fixture, tenantId, index + 1),
      ),
    },
  });

function businessCounts(value) {
  return { parents: value.parents, orders: value.orders, lookup: value.lookup };
}
function poolReady(stats) {
  assert.ok(stats.pool && stats.pool.total >= 1 && stats.pool.total <= 2);
  assert.equal(stats.pool.waiting, 0);
  assert.equal(stats.pool.idle, stats.pool.total);
}

/** Prove real authentication, row boundaries and native batching before any offered traffic. */
export async function verifyGraphqlLoader(service, fixture) {
  const send = (body, token = fixture.token) => graphqlRequest(service, fixture, body, token),
    before = service.stats();
  assert.deepEqual(businessCounts(before.nativeDispatch), { parents: 0, orders: 0, lookup: 0 });
  for (const token of ['', fixture.invalidToken, fixture.foreignTenantToken])
    assert.equal((await send({ query: loaderQuery }, token)).status, 401);
  assert.deepEqual(
    businessCounts(service.stats().nativeDispatch),
    businessCounts(before.nativeDispatch),
  );
  for (const [token, owner] of [
    [fixture.token, fixture.tenant],
    [fixture.otherTenantToken, fixture.otherTenant],
  ]) {
    const prior = service.stats();
    const response = await send({ query: loaderQuery }, token);
    assert.equal(response.status, 200);
    assert.ok(
      JSON.stringify(response.body) === expectedLoaderBody(fixture, owner),
      'The complete tenant-scoped loader result differs',
    );
    const after = service.stats();
    assert.deepEqual(businessCounts(after.nativeDispatch), {
      parents: prior.nativeDispatch.parents + 1,
      orders: prior.nativeDispatch.orders + 1,
      lookup: prior.nativeDispatch.lookup,
    });
    assert.equal(after.loaderBatches, prior.loaderBatches + 1);
    assert.equal(after.loaderParents, prior.loaderParents + 100);
  }
  const single = await send({
    query: '{ customer(id:1) { id tenantId name orders(first:1) { id tenantId description } } }',
  });
  assert.equal(single.status, 200);
  assert.ok(
    JSON.stringify(single.body) ===
      JSON.stringify({ data: { customer: customer(fixture, fixture.tenant, 1) } }),
    'The single-parent loader control differs',
  );
  const foreign = await send({ query: '{ customer(id:9999) { id } }' });
  assert.equal(foreign.status, 200);
  assert.deepEqual(foreign.body, { data: { customer: null } });
  const privateField = await send({ query: '{ customer(id:1) { id privateNote } }' });
  assert.equal(privateField.status, 200);
  assert.deepEqual(privateField.body.data, { customer: { id: '1', privateNote: null } });
  assert.equal(privateField.body.errors.length, 1);
  assert.equal(privateField.body.errors[0].extensions.code, 'EK_GQL_FORBIDDEN');
  const settled = service.stats(),
    over = await send({ query: '{ customers(first:101) { id } }' });
  assert.ok([200, 400].includes(over.status));
  assert.equal(over.body.errors.length, 1);
  assert.equal(over.body.errors[0].extensions.code, 'EK_GQL_COMPLEXITY');
  assert.deepEqual(
    businessCounts(service.stats().nativeDispatch),
    businessCounts(settled.nativeDispatch),
  );
  assert.equal((await send({ query: '{' })).status, 400);
  const stats = service.stats(),
    protocol = service.protocol();
  assert.deepEqual(businessCounts(stats.nativeDispatch), { parents: 2, orders: 3, lookup: 3 });
  assert.equal(stats.loaderBatches, 3);
  assert.equal(stats.loaderParents, 201);
  assert.equal(stats.privateGetterReads, 0);
  assert.equal(protocol.received, 10);
  assert.equal(protocol.completed, 10);
  poolReady(stats);
  await setImmediate();
  // Prime the real SDK/usage exporters before matched traffic without dropping any records.
  await service.telemetry?.flush();
  await service.meter?.flush();
  if (service.meter)
    assert.deepEqual(service.meter.snapshot(), { activeSessions: 0, queueDepth: 0, dropped: 0 });
  execution.set(service, { stats, protocol });
  return {
    rejectedCredentials: 3,
    tenantScopedHundredParentRequests: 2,
    singleParentControl: true,
    independentlyObservedBusinessStatements: 8,
    hundredParentQueryStatements: 2,
    foreignKnownRowDenied: true,
    privateGetterReads: 0,
    pageRefusedBeforeSql: true,
    actualPageRefusalHttpStatus: over.status,
    parserNegativeControl: true,
    exportersPreparedBeforeTraffic: true,
  };
}

/** Bound one full verified HTTP/SQL result per fixed offer; retain only numeric completion state. */
export function graphqlLoaderWindow(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const initial = execution.get(service);
  assert.ok(initial, 'Verify the actual PostgreSQL loader before preparing its windows');
  let ownedFixture = fixture,
    expected = expectedLoaderBody(fixture, fixture.tenant),
    selected = false,
    started = 0,
    completed = 0,
    checked = 0,
    active = 0,
    closed = false;
  const operation = loaderOperations[0];
  return {
    workload: {
      async [operation]() {
        assert.ok(!closed && selected && active === 0 && started < maxCalls);
        started++;
        active++;
        try {
          const prior = service.stats();
          const response = await graphqlRequest(
            service,
            ownedFixture,
            { query: loaderQuery },
            ownedFixture.token,
          );
          assert.equal(response.status, 200);
          assert.ok(
            JSON.stringify(response.body) === expected,
            'The full PostgreSQL loader response differs',
          );
          const after = service.stats();
          assert.deepEqual(businessCounts(after.nativeDispatch), {
            parents: prior.nativeDispatch.parents + 1,
            orders: prior.nativeDispatch.orders + 1,
            lookup: prior.nativeDispatch.lookup,
          });
          assert.equal(after.loaderBatches, prior.loaderBatches + 1);
          assert.equal(after.loaderParents, prior.loaderParents + 100);
          assert.equal(after.privateGetterReads, 0);
          assert.equal(closed, false);
          completed++;
          return true;
        } finally {
          active--;
        }
      },
    },
    validate(name) {
      assert.equal(name, operation);
      selected = true;
      return (value) => {
        assert.equal(closed, false);
        assert.equal(value, true);
        assert.ok(checked < completed);
        checked++;
      };
    },
    close() {
      closed = true;
      ownedFixture = undefined;
      expected = undefined;
    },
    complete(records) {
      assert.equal(closed, false);
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          calls = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, operation);
        assert.equal(record.operationsPerBatch, 1);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.equal(record.rawLatency.values.length, record.sampleCount);
        assert.ok(calls > 0 && calls <= maxCalls);
        assert.equal(active, 0);
        for (const value of [started, completed, checked]) assert.equal(value, calls);
        const stats = service.stats(),
          protocol = service.protocol();
        assert.deepEqual(businessCounts(stats.nativeDispatch), {
          parents: initial.stats.nativeDispatch.parents + calls,
          orders: initial.stats.nativeDispatch.orders + calls,
          lookup: initial.stats.nativeDispatch.lookup,
        });
        assert.equal(stats.nativeDispatch.resets, initial.stats.nativeDispatch.resets + calls * 2);
        assert.equal(stats.loaderBatches, initial.stats.loaderBatches + calls);
        assert.equal(stats.loaderParents, initial.stats.loaderParents + calls * 100);
        assert.equal(stats.privateGetterReads, 0);
        assert.equal(protocol.received, initial.protocol.received + calls);
        assert.equal(protocol.completed, protocol.received);
        assert.deepEqual(protocol.statuses, {
          ...initial.protocol.statuses,
          200: initial.protocol.statuses[200] + calls,
        });
        poolReady(stats);
        return {
          checkedHundredParentCallbacks: checked,
          actualNativeBusinessStatements:
            stats.nativeDispatch.parents +
            stats.nativeDispatch.orders +
            stats.nativeDispatch.lookup,
          measuredAndWarmupNativeBusinessStatements: calls * 2,
          actualLoaderBatches: stats.loaderBatches,
          actualLoaderParents: stats.loaderParents,
          actualHttpRequests: protocol.completed,
          authenticatedHttpRequests: protocol.completed - 3,
          expectedGraphqlChildren: 6 + calls,
          privateGetterReads: 0,
          actualPool: stats.pool,
          activeCallbacks: active,
          retainedPrivateResponseChecks: 0,
        };
      } finally {
        this.close();
        execution.delete(service);
      }
    },
  };
}
