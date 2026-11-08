// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import http2, { createSecureServer } from 'node:http2';
import { syncBuiltinESMExports } from 'node:module';
import { setImmediate } from 'node:timers';
import { readFile, mkdtemp, rm, stat, rename, symlink, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { graphqlH2Plan } from '../graphql-h2-policy.mjs';
import { graphqlH2Request } from '../graphql-h2-client.mjs';
import {
  createGraphqlH2Fixture,
  createGraphqlH2Server,
  graphqlH2Cycle,
  graphqlH2PrivateValues,
  verifyGraphqlH2,
} from '../graphql-h2-workload.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import { runGraphqlH2Worker } from '../graphql-h2-worker.mjs';
import { graphqlH2RunMetadata, runGraphqlH2 } from '../graphql-h2.mjs';
import {
  captureGraphqlH2Usage,
  saveGraphqlH2ArtifactMetadata,
  graphqlH2ArtifactMetadata,
} from '../graphql-h2-evidence.mjs';

test('GraphQL H2 plans require an explicit transport and preserve bounded common load and duration', () => {
  for (const transport of ['http2', 'http1-fallback']) {
    const plan = graphqlH2Plan([
      '--measure',
      '--transport',
      transport,
      '--output',
      '/private/gql-h2',
      '--rate',
      '2',
      '--concurrency',
      '1',
    ]);
    assert.equal(plan.transport, transport);
    assert.equal(plan.warmupSeconds, 60);
    assert.equal(plan.measuredSeconds, 180);
    assert.equal(plan.maxObservations, 200000);
    assert.equal(plan.maxRawBytes, 16777216);
  }
  for (const args of [
    [],
    ['--transport', 'http'],
    ['--transport', 'http2', '--concurrency', '100'],
    ['--transport', 'http2', '--rate', '51'],
    ['--transport', 'http2', '--protocol', 'http'],
    ['--transport', 'http2', '--load', 'closed'],
    ['--transport', 'http2', '--transport', 'http2'],
  ])
    assert.throws(() => graphqlH2Plan(['--smoke', '--output', '/private/gql-h2', ...args]));
  assert.throws(() =>
    graphqlH2Plan(['--measure', '--transport', 'http2', '--output', '/private/gql-h2']),
  );
});

for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'])
  test(
    `Actual ${mode} GraphQL uses one verified TLS listener for h2 and HTTP1 fallback with real denials and retirement`,
    { timeout: 60000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'gqlh2-'));
      let authority, collector, server;
      try {
        authority = await createGraphqlH2Fixture();
        collector = await createGraphqlSustainedCollector(
          graphqlH2PrivateValues(authority.fixture),
        );
        await collector.begin(directory);
        server = await createGraphqlH2Server(authority.fixture, mode, {
          directory,
          collector: collector.endpoint,
          transport: 'http2',
        });
        const checked = await verifyGraphqlH2(server, authority.fixture);
        assert.equal(checked.sameSecureListener, true);
        assert.equal(checked.depthAndPrivateFieldAndBodyDenials, true);
        for (const transport of ['http2', 'http1-fallback']) {
          const before = server.stats().callbacks;
          for (const tenant of [0, 1]) {
            const result = await graphqlH2Cycle(server, authority.fixture, transport, tenant);
            assert.equal(result.tls.authorized, true);
            assert.equal(result.tls.protocol, 'TLSv1.3');
            assert.equal(result.tls.alpn, transport === 'http2' ? 'h2' : 'http/1.1');
            assert.equal(result.tls.resumed, false);
            assert.equal(result.requestClosed, true);
            assert.equal(result.socketClosed, true);
            assert.equal(result.sessionClosed, transport === 'http2' ? true : null);
            assert.ok(
              result.elapsedMs >= result.handshakeFromStartMs && result.handshakeFromStartMs >= 0,
            );
          }
          assert.equal(server.stats().callbacks - before, 2);
        }
        await server.drainWire();
        const observed = server.stats();
        assert.equal(observed.wire.http2SessionsOpened, observed.wire.http2SessionsClosed);
        assert.equal(observed.wire.activeHttp2Sessions, 0);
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
        if (instrumentation.usage) {
          assert.ok(instrumentation.usage.graphqlChildren > 0);
          assert.equal(
            instrumentation.usage.correctlyParented,
            instrumentation.usage.graphqlChildren,
          );
          assert.equal(instrumentation.usage.duplicateChildByteCounters, 0);
        }
        await server.close();
        server = undefined;
        const exported = await collector.end();
        assert.equal(exported.failures, 0);
        if (['STANDARD', 'DETAILED'].includes(mode)) {
          assert.ok(exported.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
          if (mode === 'DETAILED') assert.ok(exported.spans > 0);
        } else assert.equal(exported.receivedBodies, 0);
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
      await assert.rejects(stat(authority.fixture.privateKeyFile), { code: 'ENOENT' });
    },
  );

test(
  'Actual HTTP2 cancellation waits for physical stream, session and TLS retirement without a response',
  { timeout: 15000 },
  async () => {
    const authority = await createGraphqlH2Fixture(),
      sessions = new Set();
    let server,
      ended,
      closedStreams = 0;
    const aborted = new AbortController();
    try {
      server = createSecureServer({
        key: await readFile(authority.fixture.privateKeyFile),
        cert: await readFile(authority.fixture.certificateFile),
        minVersion: 'TLSv1.3',
        allowHTTP1: true,
      });
      server.on('session', (session) => {
        sessions.add(session);
        session.on('error', () => {});
        session.once('close', () => sessions.delete(session));
      });
      const retired = new Promise((done) => {
        ended = done;
        server.once('stream', (stream) => {
          stream.on('error', () => {});
          stream.once('close', () => {
            closedStreams++;
            done();
          });
          aborted.abort();
        });
      });
      await new Promise((done, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', done);
      });
      await assert.rejects(
        graphqlH2Request('https://127.0.0.1:' + server.address().port, authority.fixture, 'http2', {
          signal: aborted.signal,
        }),
        { code: 'ABORT_ERR' },
      );
      await retired;
      assert.equal(closedStreams, 1);
    } finally {
      ended?.();
      for (const session of sessions) session.destroy();
      try {
        if (server) await new Promise((done) => server.close(done));
      } finally {
        await authority.close();
      }
    }
  },
);

for (const transport of ['http2', 'http1-fallback'])
  test(
    `Actual ${transport} worker retains exact bounded raw samples and measured-window native protocol counters`,
    { timeout: 60000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'gqlh2worker-'));
      let authority, collector;
      try {
        authority = await createGraphqlH2Fixture();
        collector = await createGraphqlSustainedCollector(
          graphqlH2PrivateValues(authority.fixture),
        );
        await collector.begin(directory);
        const rawPath = join(directory, 'raw.jsonl'),
          result = await runGraphqlH2Worker({
            kind: 'smoke',
            fixture: authority.fixture,
            mode: 'FRAMEWORK',
            transport,
            directory,
            collector: collector.endpoint,
            rate: 2,
            concurrency: 1,
            warmupSeconds: 0,
            measuredSeconds: 1,
            rawPath,
            maxObservations: 100,
            maxRawBytes: 16384,
          });
        assert.equal(result.ok, true, JSON.stringify(result.report));
        const report = result.report;
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.timed, true);
        assert.equal(report.releaseGate, false);
        assert.equal(report.measurement.completed, 2);
        assert.ok(report.measurement.elapsedMs >= 1000);
        assert.equal(report.measurement.client.requestsClosed, 2);
        assert.equal(report.measurement.client.socketsClosed, 2);
        assert.equal(report.measurement.serverWire.successfulHandshakes, 2);
        assert.equal(report.rawArtifact.count, 2);
        assert.equal(report.resource.gcDelivery.observerDisconnected, true);
        const raw = (await readFile(rawPath, 'utf8')).trim().split('\n').map(JSON.parse);
        assert.equal(raw.length, 2);
        assert.equal((await stat(rawPath)).mode & 0o777, 0o600);
        const wire = (await readFile(join(directory, 'wire.jsonl'), 'utf8'))
          .trim()
          .split('\n')
          .map(JSON.parse);
        assert.equal(wire.length, 2);
        assert.equal(report.wireArtifact.records, 2);
        assert.equal((await stat(join(directory, 'wire.jsonl'))).mode & 0o777, 0o600);
        for (const row of wire) {
          assert.equal(row.authorized, true);
          assert.equal(row.resumed, false);
          assert.equal(row.tlsProtocol, 'TLSv1.3');
          assert.equal(row.httpVersion, transport === 'http2' ? '2.0' : '1.1');
          assert.equal(row.alpn, transport === 'http2' ? 'h2' : 'http/1.1');
          assert.ok(
            row.connectAndTlsMs >= 0 &&
              row.postHandshakeMs >= 0 &&
              Math.abs(row.totalWireMs - row.connectAndTlsMs - row.postHandshakeMs) < 0.000001,
          );
          assert.equal(row.requestClosed, true);
          assert.equal(row.socketClosed, true);
          assert.equal(row.sessionClosed, transport === 'http2' ? true : null);
        }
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
  'Late physical server-close failure preserves actual completed GraphQL raw and resource observations as unverified',
  { timeout: 60000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'gqlh2late-'));
    const original = http2.createSecureServer;
    let authority,
      collector,
      actualCloseEvents = 0,
      reportedCloseErrors = 0;
    t.mock.method(http2, 'createSecureServer', function (...args) {
      const server = Reflect.apply(original, this, args),
        off = server.off;
      server.once('close', () => actualCloseEvents++);
      server.off = function (event, listener) {
        const value = Reflect.apply(off, this, [event, listener]);
        if (event === 'secureConnection') {
          reportedCloseErrors++;
          throw Object.assign(new Error('Owned late observer cleanup failure'), {
            code: 'ERR_OWNED_CLEANUP',
          });
        }
        return value;
      };
      return server;
    });
    syncBuiltinESMExports();
    try {
      authority = await createGraphqlH2Fixture();
      collector = await createGraphqlSustainedCollector(graphqlH2PrivateValues(authority.fixture));
      await collector.begin(directory);
      const result = await runGraphqlH2Worker({
        fixture: authority.fixture,
        mode: 'BASELINE',
        transport: 'http2',
        directory,
        collector: collector.endpoint,
        rate: 2,
        concurrency: 1,
        warmupSeconds: 0,
        measuredSeconds: 1,
        rawPath: join(directory, 'raw.jsonl'),
        maxObservations: 100,
        maxRawBytes: 16384,
      });
      await new Promise(setImmediate);
      assert.equal(actualCloseEvents, 1);
      assert.equal(reportedCloseErrors, 1);
      assert.equal(result.ok, false);
      assert.equal(result.report.stage, 'cleanup');
      assert.equal(result.report.releaseGate, false);
      assert.equal(result.report.measurement.completed, 2);
      assert.equal(result.report.measurement.client.socketsClosed, 2);
      assert.equal(result.report.measurement.client.sessionsClosed, 2);
      assert.equal(result.report.rawArtifact.count, 2);
      assert.equal(result.report.wireArtifact.records, 2);
      assert.equal(result.report.resource.gcDelivery.observerDisconnected, true);
      assert.equal(
        (await readFile(join(directory, 'raw.jsonl'), 'utf8')).trim().split('\n').length,
        2,
      );
      assert.equal(
        (await readFile(join(directory, 'wire.jsonl'), 'utf8')).trim().split('\n').length,
        2,
      );
      assert.equal((await collector.end()).failures, 0);
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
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
  'Actual public exporter rotation preserves every HTTP/GraphQL usage row and canonical nullable sidecars',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gqlh2rotation-'));
    let authority, collector, server;
    try {
      authority = await createGraphqlH2Fixture();
      collector = await createGraphqlSustainedCollector(graphqlH2PrivateValues(authority.fixture));
      await collector.begin(directory);
      server = await createGraphqlH2Server(authority.fixture, 'DETAILED', {
        transport: 'http2',
        directory,
        collector: collector.endpoint,
        usageRotation: { maxFileBytes: 65536, retainedFiles: 16 },
      });
      for (let index = 0; index < 80; index++)
        await graphqlH2Cycle(server, authority.fixture, 'http2', index % 2);
      const instrumentation = await server.complete(),
        usage = instrumentation.usage;
      assert.equal(server.stats().callbacks, 80);
      assert.deepEqual(server.stats().tenantCallbacks, [40, 40]);
      assert.equal(usage.httpParents, 80);
      assert.equal(usage.graphqlChildren, 80);
      assert.equal(usage.correctlyParented, 80);
      assert.equal(usage.rows, 160);
      assert.equal(usage.rows, instrumentation.meter.exported);
      assert.equal(instrumentation.meter.enqueued, instrumentation.meter.exported);
      assert.ok(usage.members.length >= 2 && usage.bytes > 65536);
      const seed = await graphqlH2RunMetadata(
        graphqlH2Plan(['--verify', '--transport', 'http2', '--output', join(directory, 'unused')]),
      );
      const metadata = {
          ...seed,
          loadProfile: {
            kind: 'finite-authenticated-fixture',
            requests: 80,
            offeredRate: null,
            concurrency: 1,
          },
        },
        report = {
          mode: 'DETAILED',
          measured: false,
          measurement: { completed: 80, errorRate: 0 },
          resource: null,
          instrumentation,
        };
      for (const member of usage.members) {
        assert.equal((await readFile(join(directory, member.file))).length, member.bytes);
        const name = await saveGraphqlH2ArtifactMetadata(directory, metadata, report, {
            ...member,
            scope: 'Stock usage for the complete finite authenticated fixture',
          }),
          sidecar = JSON.parse(await readFile(join(directory, name), 'utf8'));
        for (const key of [
          'scenarioId',
          'gitSha',
          'nodeVersion',
          'hardware',
          'loadProfile',
          'mode',
          'startedAt',
          'sampleCount',
          'runIterationCount',
          'percentiles',
          'throughput',
          'errorRate',
          'cpuDelta',
          'rssStatistics',
          'queueDropCount',
          'measurementCoverage',
          'environmentVersions',
        ])
          assert.ok(Object.hasOwn(sidecar, key), key);
        assert.equal(sidecar.gitSha, seed.gitSha);
        assert.equal(sidecar.nodeVersion, process.version);
        assert.equal(sidecar.sampleCount, 80);
        assert.equal(sidecar.measured, false);
        assert.equal(sidecar.releaseGate, false);
        for (const key of ['percentiles', 'throughput', 'cpuDelta', 'rssStatistics'])
          assert.equal(sidecar[key], null);
        assert.equal(sidecar.queueDropCount, 0);
        assert.equal(sidecar.errorRate, 0);
        assert.equal(sidecar.artifact.sha256, member.sha256);
        assert.equal((await stat(join(directory, name))).mode & 0o777, 0o600);
      }
      await server.close();
      server = undefined;
      const original = join(directory, 'usage.jsonl.1'),
        saved = join(directory, 'owned-rotation.original');
      await rename(original, saved);
      try {
        await assert.rejects(
          captureGraphqlH2Usage(directory, graphqlH2PrivateValues(authority.fixture)),
        );
      } finally {
        await rename(saved, original);
      }
      await rename(original, saved);
      await symlink(saved, original);
      try {
        await assert.rejects(
          captureGraphqlH2Usage(directory, graphqlH2PrivateValues(authority.fixture)),
        );
      } finally {
        await unlink(original);
        await rename(saved, original);
      }
      const restored = await captureGraphqlH2Usage(
        directory,
        graphqlH2PrivateValues(authority.fixture),
      );
      assert.equal(restored.rows, 160);
      assert.equal(restored.sha256, usage.sha256);
      assert.equal((await collector.end()).failures, 0);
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
  'Actual H2 verify artifacts remain untimed functional reports without steady samples or resources',
  { timeout: 60000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gqlh2qualification-'));
    try {
      const output = join(directory, 'verify');
      const result = await runGraphqlH2(['--verify', '--transport', 'http2', '--output', output]);
      assert.equal(result.classification, 'FUNCTIONAL_PROBE');
      assert.equal(result.measured, false);
      assert.equal(result.timed, false);
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.sampleCount, 0);
      for (const profile of report.profiles) {
        assert.equal(profile.measured, false);
        assert.equal(profile.timed, false);
        assert.equal(profile.observed.message.report.resource, null);
        assert.equal(profile.observed.message.report.measurement.completed, 0);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test('H2 artifact qualification never infers measurement eligibility from resources or legacy flags', () => {
  for (const kind of ['verify', 'smoke', 'measure']) {
    const value = graphqlH2ArtifactMetadata(
      { kind },
      {
        measured: true,
        resource: { elapsedMs: 1, cpuDeltaMicros: { user: 2, system: 3 } },
        rawArtifact: { count: 2 },
      },
      { file: 'latency.jsonl' },
    );
    assert.equal(
      value.classification,
      kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    );
    assert.equal(value.measured, kind === 'measure');
    assert.equal(value.timed, true);
    assert.equal(value.releaseGate, false);
    assert.equal(value.sampleCount, 2);
    assert.deepEqual(value.cpuDelta, { user: 2, system: 3 });
  }
  const missingDeclaration = graphqlH2ArtifactMetadata(
    {},
    { measured: true, resource: { elapsedMs: 1 } },
    {},
  );
  assert.equal(missingDeclaration.measured, false);
  assert.equal(missingDeclaration.timed, true);
});
