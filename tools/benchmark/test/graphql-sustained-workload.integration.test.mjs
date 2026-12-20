// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseMeteringEvent } from '@arkenivajs/metering';
import { createGraphqlSustainedFixture } from '../graphql-sustained-fixture.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import { runGraphqlSustainedWorker, verifyGraphqlSustained } from '../graphql-sustained-worker.mjs';
import {
  createGraphqlSustainedServer,
  graphqlSustainedCycle,
} from '../graphql-sustained-workload.mjs';

assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'GraphQL sustained integration requires an explicitly disposable PostgreSQL fixture',
);

test(
  'A finite 100-client HTTPS batch uses actual configured sockets and retires every authenticated GraphQL request in all profiles',
  { timeout: 120000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gql100-'));
    let authority, collector, server;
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
      for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
        const profile = join(directory, mode.toLowerCase());
        await mkdir(profile, { mode: 0o700 });
        await collector.begin(profile);
        server = await createGraphqlSustainedServer(authority.fixture, mode, {
          protocol: 'https',
          concurrency: 100,
          directory: profile,
          collector: collector.endpoint,
        });
        await verifyGraphqlSustained(server, authority.fixture);
        server.resetClientObservations();
        const before = server.stats();
        await Promise.all(
          Array.from({ length: 100 }, (_value, index) =>
            graphqlSustainedCycle(server, authority.fixture, 'simple-query', index % 2),
          ),
        );
        const after = server.stats(),
          actual = after.client;
        assert.equal(actual.configuredMaxSockets, 100);
        assert.equal(actual.started, 100);
        assert.equal(actual.completed, 100);
        assert.equal(actual.peakInFlight, 100);
        assert.equal(actual.inFlight + actual.errors + actual.peakAgentQueued, 0);
        assert.deepEqual(actual.statuses, { 200: 100 });
        assert.equal(after.callbacks - before.callbacks, 100);
        assert.equal(after.businessStatements, before.businessStatements);
        assert.equal(after.privateReads, 0);
        const instrumentation = await server.complete();
        assert.equal(instrumentation.logFailure, false);
        if (instrumentation.telemetry)
          assert.equal(
            instrumentation.telemetry.droppedSpans +
              instrumentation.telemetry.droppedMetrics +
              instrumentation.telemetry.exportFailures,
            0,
          );
        if (instrumentation.meter)
          assert.equal(instrumentation.meter.dropped + instrumentation.meter.failedExports, 0);
        await server.close();
        server = undefined;
        const exported = await collector.end();
        assert.equal(exported.failures, 0);
        if (mode === 'DETAILED') assert.ok(exported.spans > 0);
      }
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
assert.equal(typeof process.env.ARKENIVA_POSTGRES_URL, 'string');

test(
  'Continuous closed100 HTTPS traffic preserves every accepted JSONL event with the default export deadline',
  { timeout: 60000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'gql-meter-batch-'));
    let authority, collector;
    try {
      authority = await createGraphqlSustainedFixture();
      collector = await createGraphqlSustainedCollector([
        ...authority.fixture.tokens,
        authority.fixture.databaseUrl,
        'private-order-',
        'owned-private-note',
      ]);
      await collector.begin(directory);
      const result = await runGraphqlSustainedWorker({
        fixture: authority.fixture,
        mode: 'STANDARD',
        protocol: 'https',
        directory,
        collector: collector.endpoint,
        scenario: 'simple-query',
        rate: null,
        concurrency: 100,
        load: 'closed',
        warmupSeconds: 2,
        measuredSeconds: 12,
        rawPath: join(directory, 'latency.jsonl'),
      });
      const observed = result.report.instrumentation;
      t.diagnostic(
        JSON.stringify({
          continuousJsonlBatch: true,
          ok: result.ok,
          stage: result.report.stage ?? null,
          errorCode: result.report.errorCode ?? null,
          warmups: result.report.warmup?.completed ?? null,
          steady: result.report.measurement?.completed ?? null,
          meter: observed?.meter ?? null,
        }),
      );
      assert.equal(result.ok, true, 'Continuous GraphQL traffic lost accepted usage events');
      assert.equal(result.report.releaseGate, false);
      assert.ok(result.report.warmup.completed > 0);
      assert.ok(result.report.measurement.completed > 0);
      assert.equal(result.report.measurement.client.peakInFlight, 100);
      assert.equal(result.report.measurement.errors, 0);
      assert.equal(observed.meter.dropped + observed.meter.failedExports, 0);
      assert.equal(observed.meter.enqueued, observed.meter.exported);
      assert.equal(observed.technical.usageRows, observed.meter.exported);
      assert.equal(observed.telemetry.droppedSpans + observed.telemetry.exportFailures, 0);
      assert.equal((await collector.end()).failures, 0);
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
  },
);

test(
  'Missing complete GraphQL usage pairs cannot qualify a profile even when all SDK exports succeeded',
  { timeout: 60000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'gql-usage-gap-'));
    let authority, collector, server;
    try {
      authority = await createGraphqlSustainedFixture();
      collector = await createGraphqlSustainedCollector([
        ...authority.fixture.tokens,
        authority.fixture.databaseUrl,
        'private-order-',
        'owned-private-note',
      ]);
      await collector.begin(directory);
      server = await createGraphqlSustainedServer(authority.fixture, 'STANDARD', {
        protocol: 'https',
        concurrency: 1,
        directory,
        collector: collector.endpoint,
      });
      await verifyGraphqlSustained(server, authority.fixture);
      const first = await server.complete(),
        path = join(directory, 'usage.jsonl'),
        rows = (await readFile(path, 'utf8'))
          .trim()
          .split('\n')
          .map((line) => parseMeteringEvent(JSON.parse(line))),
        child = rows.find((event) => event.operation.startsWith('graphql.')),
        removed = new Set([child.operationId, child.parentOperationId]),
        retained = rows.filter((event) => !removed.has(event.operationId));
      assert.equal(first.technical.httpParents, first.technical.graphqlChildren);
      assert.equal(first.meter.enqueued, rows.length);
      assert.equal(first.meter.exported, rows.length);
      assert.equal(rows.length - retained.length, 2);
      // Remove only one complete pair from this test-owned, quiescent artifact.
      await writeFile(path, retained.map((event) => JSON.stringify(event)).join('\n') + '\n');
      let accepted, failure;
      try {
        accepted = await server.complete();
      } catch (error) {
        failure = error;
      }
      t.diagnostic(
        JSON.stringify({
          usageCompletenessGap: true,
          expectedRows: rows.length,
          retainedRows: retained.length,
          sdkExported: first.meter.exported,
          acceptedParents: accepted?.technical?.httpParents ?? null,
          rejected: failure !== undefined,
        }),
      );
      assert.ok(failure, 'A complete missing parent/child pair must invalidate usage evidence');
      assert.equal(failure.code, 'ERR_ASSERTION');
      const observed = server.instrumentationSnapshot();
      assert.equal(observed.technical, null);
      assert.equal(observed.meter.enqueued, rows.length);
      assert.equal(observed.meter.exported, rows.length);
      assert.equal(observed.meter.dropped + observed.meter.failedExports, 0);
      assert.equal(observed.telemetry.exportFailures, 0);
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

test(
  'Failed actual GraphQL exports preserve their numeric quality evidence and never qualify a profile',
  { timeout: 60000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'gql-export-failure-'));
    let authority, collector;
    let attempts = 0,
      privateLeak = false;
    try {
      authority = await createGraphqlSustainedFixture();
      const privateValues = [
        ...authority.fixture.tokens,
        authority.fixture.readOnlyToken,
        authority.fixture.invalidToken,
        authority.fixture.databaseUrl,
        'private-order-',
        'owned-private-note',
      ];
      collector = createServer((request, response) => {
        const chunks = [];
        let bytes = 0;
        request.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 1048576) request.destroy();
          else chunks.push(chunk);
        });
        request.once('error', () => response.destroy());
        request.once('end', () => {
          attempts++;
          const encoded = Buffer.concat(chunks).toString('utf8');
          privateLeak ||= privateValues.some((value) => encoded.includes(value));
          response.writeHead(503, { 'content-type': 'application/json' }).end('{}');
        });
      });
      await new Promise((done, reject) => {
        collector.once('error', reject);
        collector.listen(0, '127.0.0.1', done);
      });
      const endpoint = 'http://127.0.0.1:' + collector.address().port,
        before = await authority.observe(),
        result = await runGraphqlSustainedWorker({
          fixture: authority.fixture,
          mode: 'DETAILED',
          protocol: 'https',
          directory,
          collector: endpoint,
          scenario: 'simple-query',
          rate: 2,
          concurrency: 1,
          warmupSeconds: 0,
          measuredSeconds: 0,
          rawPath: join(directory, 'latency.jsonl'),
        });
      t.diagnostic(
        JSON.stringify({
          failedExporterEvidence: true,
          profileOk: result.ok,
          stage: result.report.stage,
          errorCode: result.report.errorCode,
          actualExporterAttempts: attempts,
          exportFailures: result.report.instrumentation?.telemetry?.exportFailures ?? null,
          activeSpans: result.report.instrumentation?.telemetry?.activeSpans ?? null,
          technicalUsageVerified: result.report.instrumentation?.technical != null,
          privateLeak,
        }),
      );
      assert.equal(result.ok, false);
      assert.equal(result.report.stage, 'instrumentation');
      assert.equal(result.report.releaseGate, false);
      assert.equal(result.report.errorCode, 'EK_BACKEND_UNAVAILABLE');
      assert.ok(attempts > 0);
      assert.equal(privateLeak, false);
      assert.equal((await authority.observe()).receipts - before.receipts, 2);
      const observed = result.report.instrumentation;
      assert.ok(observed, 'Retain actual quality counters when their acceptance gate fails');
      assert.ok(observed.telemetry.exportFailures > 0);
      assert.equal(observed.telemetry.activeSpans, 0);
      assert.equal(observed.telemetry.spansStarted, observed.telemetry.spansEnded);
      assert.equal(observed.meter.dropped + observed.meter.failedExports, 0);
      assert.equal(observed.technical, null);
      assert.equal(observed.logFailure, false);
      const encoded = JSON.stringify(result);
      for (const value of [...privateValues, endpoint])
        assert.equal(encoded.includes(value), false, 'A failed profile leaked private inputs');
    } finally {
      try {
        if (collector?.listening) {
          collector.closeAllConnections();
          await new Promise((done, reject) =>
            collector.close((error) => (error ? reject(error) : done())),
          );
        }
      } finally {
        try {
          await authority?.close();
        } finally {
          await rm(directory, { recursive: true, force: true });
        }
      }
    }
  },
);

test(
  'Four actual HTTPS GraphQL profiles verify tenant-isolated PostgreSQL batching, durable receipts, denials and real exports',
  { timeout: 120000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gqlpg-'));
    let authority, collector;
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
      for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
        const profile = join(directory, mode.toLowerCase());
        await mkdir(profile, { mode: 0o700 });
        const before = await authority.observe();
        await collector.begin(profile);
        const result = await runGraphqlSustainedWorker({
          fixture: authority.fixture,
          mode,
          protocol: 'https',
          directory: profile,
          collector: collector.endpoint,
          scenario: 'nested-loader',
          rate: 2,
          concurrency: 1,
          warmupSeconds: 0,
          measuredSeconds: 0,
          rawPath: join(profile, 'latency.jsonl'),
        });
        const exported = await collector.end(),
          after = await authority.observe();
        assert.equal(result.ok, true, JSON.stringify(result.report));
        assert.equal(result.report.resource, null);
        assert.equal(result.report.verification.actualHundredParentSqlStatements, 2);
        assert.equal(result.report.verification.depthDeniedBeforeResolversAndSql, true);
        assert.equal(after.receipts - before.receipts, 2);
        assert.equal(exported.failures, 0);
        if (['STANDARD', 'DETAILED'].includes(mode)) {
          assert.ok(exported.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
          assert.ok(result.report.instrumentation.technical.graphqlChildren > 0);
          assert.equal(result.report.instrumentation.technical.duplicateChildByteCounters, 0);
          if (mode === 'DETAILED') assert.ok(exported.spans > 0);
        } else assert.equal(exported.receivedBodies, 0);
      }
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
  },
);
