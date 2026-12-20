// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Writable } from 'node:stream';
import { createServer } from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import { createApplication, COMPONENTS } from '@arkenivajs/core';
import type { Plugin, VerifiedTenantContext, TenantId } from '@arkenivajs/core';
import type { Telemetry } from '@arkenivajs/core';
import { loggingPlugin } from '@arkenivajs/logging';
import type { ManagedLogger } from '@arkenivajs/logging';
import { DURATION_BUCKETS_SECONDS, telemetryPlugin } from '@arkenivajs/telemetry';
import type { ManagedTelemetry } from '@arkenivajs/telemetry';
import { createMeter } from '@arkenivajs/metering';
import { socketPlugin, SOCKET_CAPABILITY } from '../../dist/index.js';
import type { SocketService } from '../../dist/index.js';

interface Point {
  asDouble: number;
  attributes: { key: string; value: { stringValue?: string } }[];
}
interface Envelope {
  resourceSpans?: {
    scopeSpans: { spans: { name: string; traceId: string; parentSpanId?: string }[] }[];
  }[];
  resourceMetrics?: {
    scopeMetrics: {
      metrics: {
        name: string;
        unit: string;
        sum?: { isMonotonic: boolean; dataPoints: Point[] };
        gauge?: { dataPoints: Point[] };
        histogram?: { dataPoints: { sum: number; explicitBounds: number[]; count: string }[] };
      }[];
    }[];
  }[];
}
test(
  'Actual native socket observations detach log, OTel and tenant accounting scopes with exact payload units',
  { timeout: 5000 },
  async () => {
    const envelopes: Envelope[] = [],
      lines: string[] = [],
      collector = createServer(async (request, response) => {
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(chunk);
        envelopes.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        response.setHeader('content-type', 'application/json');
        response.end('{}');
      });
    await new Promise<void>((resolve) => collector.listen(0, '127.0.0.1', resolve));
    const endpoint = collector.address();
    assert.ok(endpoint && typeof endpoint === 'object');
    const destination = new Writable({
        write(chunk: Buffer, _encoding, done) {
          lines.push(chunk.toString('utf8'));
          done();
        },
      }),
      serviceIdentity = {
        name: 'socket-observation',
        version: '1.0.0',
        environment: 'test' as const,
      },
      tenant: VerifiedTenantContext = Object.freeze({
        tenantId: 'owned-fixture-tenant' as TenantId,
        identity: {
          subject: 'fixture',
          issuer: 'https://issuer.invalid',
          audience: ['fixture'],
          scopes: [],
          claims: {},
        },
        verifiedAt: new Date().toISOString(),
        source: 'oidc',
      }),
      owned = new WeakSet<object>([tenant]),
      meter = createMeter({
        service: serviceIdentity,
        auth: {
          isVerifiedTenant(value): value is VerifiedTenantContext {
            return typeof value === 'object' && value !== null && owned.has(value);
          },
        },
        enabled: true,
        exporter: { kind: 'jsonl', async export() {}, async close() {} },
      }),
      meterOwner: Plugin = {
        id: 'meter-scope-fixture',
        version: '1.0.0',
        capabilities: new Set(['meter']),
        init(context) {
          context.provide(COMPONENTS.meter, meter);
        },
        async close() {
          await meter.close();
        },
      },
      app = await createApplication({
        service: serviceIdentity,
        logging: { level: 'debug' },
        telemetry: { mode: 'standard', samplingRatio: 1 },
        plugins: [
          socketPlugin(),
          loggingPlugin({ destination }),
          telemetryPlugin({
            endpoint: `http://127.0.0.1:${endpoint.port}`,
            allowInsecureLoopback: true,
            exportTimeoutMs: 1000,
            exportIntervalMs: 1000,
          }),
          meterOwner,
        ],
      });
    let calls = 0,
      isolated = false;
    try {
      await app.start();
      const logger = app.logger as ManagedLogger,
        telemetry = app.telemetry as ManagedTelemetry,
        sockets = app.resolve<SocketService>(SOCKET_CAPABILITY),
        session = meter.start({ tenant, operation: 'unrelated.request' });
      let outerTrace: string | undefined;
      const listener = await logger.run(
        { requestId: 'unrelated-private-request', tenantId: 'unrelated-private-tenant' },
        () =>
          telemetry.measure('outer.request', () =>
            meter.run(session, async () => {
              outerTrace = telemetry.currentTraceId();
              const handle = sockets.createTcpServer(
                { name: 'observed', port: 0 },
                async (peer) => {
                  calls++;
                  isolated =
                    meter.current() === undefined && telemetry.currentTraceId() !== outerTrace;
                  logger.info('socket.fixture.handler');
                  for await (const bytes of peer.chunks()) await peer.send(bytes);
                  await peer.end();
                },
              );
              await handle.start();
              return handle;
            }),
          ),
      );
      const client = net.connect(listener.boundAddress!.network!.port, '127.0.0.1');
      await once(client, 'connect');
      client.end(Buffer.from('private-raw-payload'));
      const received: Buffer[] = [];
      for await (const bytes of client) received.push(bytes);
      assert.equal(Buffer.concat(received).toString('utf8'), 'private-raw-payload');
      assert.equal(calls, 1);
      assert.equal(isolated, true);
      session.end();
      await listener.stop();
      await telemetry.flush();
      await logger.flush();
      const spans = envelopes
          .flatMap((value) => value.resourceSpans ?? [])
          .flatMap((value) => value.scopeSpans.flatMap((scope) => scope.spans)),
        handler = spans.find((value) => value.name === 'socket.handler');
      assert.ok(handler);
      assert.notEqual(handler.traceId, outerTrace);
      assert.ok(!handler.parentSpanId);
      const metrics = envelopes
          .flatMap((value) => value.resourceMetrics ?? [])
          .flatMap((value) => value.scopeMetrics.flatMap((scope) => scope.metrics)),
        metric = (suffix: string) => {
          const selected = metrics
            .filter((value) => value.name === 'arkenivajs.socket.' + suffix)
            .at(-1);
          assert.ok(selected, 'Missing socket metric ' + suffix);
          return selected;
        };
      for (const [suffix, expected, unit] of [
        ['payload.received', 19, 'By'],
        ['payload.sent', 19, 'By'],
        ['connections.accepted', 1, '{connection}'],
        ['connections.closed', 1, '{connection}'],
      ] as const) {
        const counter = metric(suffix);
        assert.equal(counter.unit, unit);
        assert.equal(counter.sum?.isMonotonic, true);
        assert.equal(counter.sum!.dataPoints.length, 1);
        const point = counter.sum!.dataPoints[0]!;
        assert.equal(point.asDouble, expected);
        assert.deepEqual(
          Object.fromEntries(point.attributes.map(({ key, value }) => [key, value.stringValue])),
          {
            'network.transport': 'tcp',
            'server.kind': 'tcp',
            protocol: 'tcp',
            outcome: 'ok',
          },
        );
      }
      for (const [suffix, unit] of [
        ['connections.active', '{connection}'],
        ['queue.pending_bytes', 'By'],
      ] as const) {
        const gauge = metric(suffix);
        assert.equal(gauge.unit, unit);
        assert.deepEqual(
          gauge.gauge?.dataPoints.map((value) => value.asDouble),
          [0],
        );
      }
      const duration = metric('operation.duration');
      assert.equal(duration.unit, 's');
      const [point] = duration.histogram!.dataPoints;
      assert.deepEqual(point?.explicitBounds, DURATION_BUCKETS_SECONDS);
      assert.equal(Number(point?.count), 1);
      assert.ok(point!.sum >= 0 && point!.sum < 5);
      assert.ok(!metrics.some((value) => value.name.startsWith('socket.')));
      const output = JSON.stringify(envelopes) + lines.join('');
      assert.ok(!output.includes('private-raw-payload'));
      assert.ok(!output.includes('unrelated-private-tenant'));
      const handlerLogs = lines.filter((line) => line.includes('socket.fixture.handler'));
      assert.equal(handlerLogs.length, 1);
      assert.ok(!handlerLogs[0]!.includes('unrelated-private-request'));
      assert.equal(meter.stats().enqueued, 1);
    } finally {
      await app.stop({ timeoutMs: 1000 });
      collector.closeAllConnections();
      await new Promise<void>((resolve) => collector.close(() => resolve()));
      destination.end();
    }
  },
);

test(
  'Failing asynchronous diagnostics and a throwing span observer cannot replay or replace native handler work',
  { timeout: 5000 },
  async () => {
    let calls = 0,
      drops = 0;
    const trace: Telemetry & { withoutScope<T>(work: () => T): T } = {
        withoutScope: (work) => work(),
        async measure(_name, work) {
          return work();
        },
        async withSpan(_name, work) {
          await work();
          throw new Error('Private observer failure');
        },
        addCounter(name) {
          if (name === 'arkenivajs.socket.observation.dropped') {
            drops++;
            return;
          }
          return Promise.reject(new Error('Private metrics failure')) as unknown as void;
        },
        recordHistogram() {
          throw new Error('Private histogram failure');
        },
        setGauge() {
          throw new Error('Private gauge failure');
        },
        async flush() {},
      },
      owner: Plugin = {
        id: 'observer-fixture',
        version: '1.0.0',
        capabilities: new Set(['telemetry']),
        init(context) {
          context.provide(COMPONENTS.telemetry, trace);
        },
        close() {},
      },
      app = await createApplication({
        service: { name: 'faulty-observer', version: '1.0.0', environment: 'test' },
        plugins: [socketPlugin(), owner],
      });
    try {
      await app.start();
      const listener = app
        .resolve<SocketService>(SOCKET_CAPABILITY)
        .createTcpServer({ name: 'safe', port: 0 }, async (peer) => {
          calls++;
          for await (const bytes of peer.chunks()) await peer.send(bytes);
          await peer.end();
        });
      await listener.start();
      const client = net.connect(listener.boundAddress!.network!.port, '127.0.0.1');
      client.end(Buffer.from('once'));
      const received: Buffer[] = [];
      for await (const bytes of client) received.push(bytes);
      assert.equal(Buffer.concat(received).toString('utf8'), 'once');
      assert.equal(calls, 1);
      await listener.stop();
      assert.ok(drops > 0);
      assert.equal(listener.stats().errors, 0);
    } finally {
      await app.stop({ timeoutMs: 1000 });
    }
  },
);
