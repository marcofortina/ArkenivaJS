// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGraphqlSustainedFixture } from '../graphql-sustained-fixture.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import { verifyGraphqlSustained } from '../graphql-sustained-worker.mjs';
import {
  createGraphqlSustainedServer,
  graphqlSustainedCycle,
} from '../graphql-sustained-workload.mjs';

assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'GraphQL scale integration requires an explicitly disposable PostgreSQL fixture',
);
assert.equal(typeof process.env.ARKENIVA_POSTGRES_URL, 'string');

/** Observe actual owned sockets before closing the Agent and application. */
function socketRetirement(agent) {
  const sockets = [
    ...new Set([
      ...Object.values(agent.sockets).flat(),
      ...Object.values(agent.freeSockets).flat(),
    ]),
  ];
  return {
    sockets,
    completed: Promise.all(
      sockets.map((socket) =>
        socket.closed ? undefined : new Promise((done) => socket.once('close', done)),
      ),
    ),
  };
}

for (const concurrency of [500, 1000])
  test(
    `A finite ${concurrency}-client authenticated HTTPS batch physically retires without queues or effects in all GraphQL profiles`,
    { timeout: 180000 },
    async (t) => {
      const directory = await mkdtemp(join(tmpdir(), 'gqlscale-'));
      let authority, collector, server;
      let stage = 'fixture',
        mode,
        batch,
        completedProfile = false;
      try {
        authority = await createGraphqlSustainedFixture();
        collector = await createGraphqlSustainedCollector([
          ...authority.fixture.tokens,
          authority.fixture.readOnlyToken,
          authority.fixture.invalidToken,
          authority.fixture.databaseUrl,
          'private-order-',
          'owned-private-note',
        ]);
        for (mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
          completedProfile = false;
          batch = undefined;
          stage = 'setup';
          const profile = join(directory, mode.toLowerCase());
          await mkdir(profile, { mode: 0o700 });
          await collector.begin(profile);
          server = await createGraphqlSustainedServer(authority.fixture, mode, {
            protocol: 'https',
            concurrency,
            directory: profile,
            collector: collector.endpoint,
          });
          stage = 'security-controls';
          await verifyGraphqlSustained(server, authority.fixture);
          const receiptsBefore = await authority.observe();
          server.resetClientObservations();
          const before = server.stats();
          stage = 'batch-and-physical-drain';
          // Every operation is actually created; no smaller pool, retry or queued scheduler is substituted.
          const outcomes = await Promise.allSettled(
            Array.from({ length: concurrency }, (_value, index) =>
              graphqlSustainedCycle(server, authority.fixture, 'simple-query', index % 2),
            ),
          );
          const after = server.stats(),
            actual = after.client;
          batch = {
            requestedClients: concurrency,
            fulfilledOperations: outcomes.filter((outcome) => outcome.status === 'fulfilled')
              .length,
            rejectedOperations: outcomes.filter((outcome) => outcome.status === 'rejected').length,
            client: actual,
            resolverCallbacks: after.callbacks - before.callbacks,
            receivedRequests: after.received - before.received,
            completedResponses: after.completed - before.completed,
            businessStatements: after.businessStatements - before.businessStatements,
            privateGetterReads: after.privateReads,
            activeGraphqlOperations: after.graphql?.activeOperations ?? null,
          };
          // Safe numeric diagnostics survive assertions and test-owned temporary-file cleanup on RED.
          t.diagnostic(JSON.stringify({ mode, concurrency, stage, batch }));
          assert.equal(batch.rejectedOperations, 0);
          assert.equal(batch.fulfilledOperations, concurrency);
          assert.equal(actual.configuredMaxSockets, concurrency);
          assert.equal(actual.started, concurrency);
          assert.equal(actual.completed, concurrency);
          assert.equal(actual.peakInFlight, concurrency);
          assert.equal(actual.peakActiveSockets, concurrency);
          assert.equal(actual.peakAgentQueued + actual.errors + actual.inFlight, 0);
          assert.deepEqual(actual.statuses, { 200: concurrency });
          assert.equal(batch.receivedRequests, concurrency);
          assert.equal(batch.completedResponses, concurrency);
          assert.equal(batch.resolverCallbacks, concurrency);
          assert.equal(batch.businessStatements, 0);
          assert.equal(batch.privateGetterReads, 0);
          if (mode !== 'BASELINE') assert.equal(batch.activeGraphqlOperations, 0);
          assert.deepEqual(await authority.observe(), receiptsBefore);
          stage = 'exports';
          const instrumentation = await server.complete();
          assert.equal(instrumentation.logFailure, false);
          if (instrumentation.telemetry)
            assert.equal(
              instrumentation.telemetry.droppedSpans +
                instrumentation.telemetry.droppedMetrics +
                instrumentation.telemetry.exportFailures +
                instrumentation.telemetry.activeSpans,
              0,
            );
          if (instrumentation.meter) {
            assert.equal(instrumentation.meter.dropped + instrumentation.meter.failedExports, 0);
            assert.equal(instrumentation.technical.duplicateChildByteCounters, 0);
            assert.ok(instrumentation.technical.graphqlChildren >= concurrency);
          }
          stage = 'socket-and-listener-retirement';
          const retirement = socketRetirement(server.agent);
          await server.close();
          await retirement.completed;
          assert.equal(retirement.sockets.length, concurrency);
          assert.equal(
            retirement.sockets.every((socket) => socket.destroyed && socket.closed),
            true,
          );
          server = undefined;
          const exported = await collector.end();
          assert.equal(exported.failures, 0);
          if (['STANDARD', 'DETAILED'].includes(mode)) {
            assert.ok(exported.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
            if (mode === 'DETAILED') assert.ok(exported.spans > 0);
          } else assert.equal(exported.receivedBodies, 0);
          completedProfile = true;
          t.diagnostic(
            JSON.stringify({
              mode,
              concurrency,
              stage: 'complete',
              batch,
              retiredSockets: retirement.sockets.length,
            }),
          );
        }
      } catch (error) {
        t.diagnostic(
          JSON.stringify({
            mode,
            concurrency,
            stage,
            completedProfile,
            batch,
            client: server?.clientSnapshot(),
          }),
        );
        throw error;
      } finally {
        try {
          await server?.close();
        } finally {
          try {
            await collector?.close();
          } finally {
            try {
              await authority?.close();
            } finally {
              await rm(directory, { recursive: true, force: true });
            }
          }
        }
      }
    },
  );
