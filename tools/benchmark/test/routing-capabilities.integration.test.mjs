// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { performance } from 'node:perf_hooks';
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';
import {
  createRoutingCapabilitiesServer,
  routingCapabilitiesRequest,
} from '../routing-capabilities-workload.mjs';

for (const visible of [0, 10, 100, 1000, 1001]) {
  test(
    `Signed HTTPS discovery preserves exactly ${visible} visible entries or explicitly rejects overflow`,
    { timeout: 120000 },
    async (t) => {
      let authority, service;
      try {
        authority = await startRoutingSustainedFixture();
        const { fixture } = authority;
        for (const mode of ['BASELINE', 'FRAMEWORK']) {
          service = await createRoutingCapabilitiesServer(fixture, mode, visible);
          const before = service.stats(),
            start = performance.now(),
            response = await routingCapabilitiesRequest(service, fixture);
          if (visible > 1000) {
            assert.equal(response.status, 503);
            assert.match(JSON.stringify(response.body), /EK_TCAP_LIMIT_EXCEEDED/);
            assert.equal(Object.hasOwn(response.body, 'capabilities'), false);
          } else {
            assert.equal(response.status, 200);
            assert.equal(response.headers['cache-control'], 'private, no-store');
            assert.match(response.headers.vary, /Authorization/i);
            assert.deepEqual(response.body, {
              schemaVersion: '1.0.0',
              revision: service.registry.revision,
              activationGeneration: 9,
              capabilities: service.expected,
            });
            assert.equal(
              new Set(response.body.capabilities.map((row) => row.operationId)).size,
              visible,
            );
          }
          t.diagnostic(
            JSON.stringify({
              mode,
              visible,
              status: response.status,
              responseBytes: response.bytes,
              observedRequestMs: performance.now() - start,
              observation: 'Single functional request; no latency or capacity acceptance',
            }),
          );
          const other = await routingCapabilitiesRequest(service, fixture, {
            token: fixture.otherToken,
          });
          assert.equal(other.status, 200);
          assert.equal(other.body.capabilities.length, 1);
          assert.equal(other.body.capabilities[0].operationId, service.registry.operations[0].id);
          for (const token of [fixture.emptyToken, fixture.unscopedToken]) {
            const empty = await routingCapabilitiesRequest(service, fixture, { token });
            assert.equal(empty.status, 200);
            assert.deepEqual(empty.body.capabilities, []);
          }
          for (const token of ['', fixture.invalidToken, fixture.foreignToken])
            assert.equal(
              (await routingCapabilitiesRequest(service, fixture, { token })).status,
              401,
            );
          for (const query of ['?limit=1', '?tenant=' + fixture.otherTenant])
            assert.equal(
              (await routingCapabilitiesRequest(service, fixture, { query })).status,
              400,
            );
          assert.deepEqual(
            service.stats(),
            before,
            'Discovery and denied requests must execute no business callback',
          );
          assert.equal(service.providerLoads(), mode === 'FRAMEWORK' ? 1 : 0);
          assert.equal(service.registry.bindings.length, visible + 1);
          assert.equal(service.registry.operations.length, Math.max(1, visible));
          await service.close();
          service = undefined;
        }
      } finally {
        try {
          await service?.close();
        } finally {
          await authority?.close();
        }
      }
    },
  );
}
