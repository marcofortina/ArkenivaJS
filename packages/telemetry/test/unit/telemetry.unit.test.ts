// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { trace, metrics, context } from '@opentelemetry/api';
import { KitError, createApplication, COMPONENTS } from '@arkenivajs/core';
import type { Plugin, Logger } from '@arkenivajs/core';
import { createTelemetry, telemetryPlugin, DURATION_BUCKETS_SECONDS } from '@arkenivajs/telemetry';
import type { TelemetryOptions, ManagedTelemetry } from '@arkenivajs/telemetry';

const service = { name: 'telemetry-test', version: '1.0.0', environment: 'test' as const };
const code = (expected: string) => (error: unknown) =>
  error instanceof KitError && error.code === expected;

test('HTTP server dimensions accept only bounded protocol values', async () => {
  const target = await receiver();
  const telemetry = createTelemetry(options(target.endpoint));
  try {
    for (const [key, valid, invalid] of [
      ['url.scheme', 'https', 'private-origin'],
      ['network.protocol.version', '2', 'untrusted-protocol'],
    ] as const) {
      assert.throws(
        () => createTelemetry({ ...options(target.endpoint), labelValues: { [key]: [invalid] } }),
        code('EK_CONFIG_INVALID'),
      );
      telemetry.recordHistogram('http.server.request.duration', 0.001, { [key]: valid });
      assert.throws(
        () => telemetry.recordHistogram('http.server.request.duration', 0.001, { [key]: invalid }),
        code('EK_CONFIG_INVALID'),
      );
      for (const name of ['app.requests', 'arkenivajs.socket.udp.received'])
        assert.throws(
          () => telemetry.addCounter(name, 1, { [key]: valid }),
          code('EK_CONFIG_INVALID'),
        );
    }
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('Socket dimensions reject arbitrary identities and stay confined to transport metrics', async () => {
  const target = await receiver(),
    telemetry = createTelemetry(options(target.endpoint));
  try {
    const name = 'arkenivajs.socket.udp.received';
    telemetry.addCounter(name, 1, {
      'network.transport': 'udp',
      'server.kind': 'udp',
      protocol: 'udp',
      outcome: 'ok',
    });
    for (const key of ['network.transport', 'server.kind', 'protocol', 'outcome']) {
      assert.throws(
        () =>
          createTelemetry({
            ...options(target.endpoint),
            labelValues: { [key]: ['private-peer'] },
          }),
        code('EK_CONFIG_INVALID'),
      );
      assert.throws(
        () => telemetry.addCounter(name, 1, { [key]: 'private-peer' }),
        code('EK_CONFIG_INVALID'),
      );
    }
    for (const fields of [
      { 'listener.name': 'private-listener' },
      { 'socket.event': 'read' },
      { method: 'GET' },
      { 'peer.address': '127.0.0.1' },
      { 'tenant.id': 'private-tenant' },
    ]) {
      assert.throws(() => telemetry.addCounter(name, 1, fields), code('EK_CONFIG_INVALID'));
      assert.throws(
        () => telemetry.setGauge('arkenivajs.socket.connections.active', 1, fields),
        code('EK_CONFIG_INVALID'),
      );
      assert.throws(
        () => telemetry.recordHistogram('arkenivajs.socket.operation.duration', 1, fields),
        code('EK_CONFIG_INVALID'),
      );
    }
    assert.throws(
      () => telemetry.addCounter('application.requests', 1, { protocol: 'tcp' }),
      code('EK_CONFIG_INVALID'),
    );
    await telemetry.flush();
    assert.ok(JSON.stringify(target.data).includes(name));
    assert.ok(!JSON.stringify(target.data).includes('private-'));
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('CSV dimensions accept only fixed operations and outcomes without cell or schema data', async () => {
  const target = await receiver(),
    telemetry = createTelemetry(options(target.endpoint));
  try {
    telemetry.addCounter('csv.rows', 2, { 'csv.operation': 'parse', 'csv.outcome': 'ok' });
    for (const attributes of [
      { 'csv.operation': 'private-cell' },
      { 'csv.outcome': 'Private parser failure' },
      { 'csv.header': 'private-header' },
      { 'csv.value': 'private-value' },
    ])
      assert.throws(
        () => telemetry.addCounter('csv.rows', 1, attributes),
        code('EK_CONFIG_INVALID'),
      );
    assert.throws(
      () =>
        createTelemetry({
          ...options(target.endpoint),
          labelValues: { 'csv.operation': ['private-cell'] },
        }),
      code('EK_CONFIG_INVALID'),
    );
    await telemetry.flush();
    const wire = JSON.stringify(target.data);
    assert.ok(wire.includes('csv.rows'));
    assert.equal(wire.includes('private-'), false);
  } finally {
    await telemetry.close();
    await target.close();
  }
});

for (const system of ['spid', 'cie'] as const)
  test(`${system.toUpperCase()} dimensions remain closed and cannot carry federation identities or provider errors`, async () => {
    const target = await receiver(),
      telemetry = createTelemetry(options(target.endpoint));
    try {
      telemetry.addCounter(system === 'spid' ? 'spid.handshakes' : 'cie.federation.checks', 1, {
        [system + '.operation']: 'begin_authentication',
        [system + '.outcome']: 'ok',
      });
      telemetry.addCounter(system === 'spid' ? 'spid.trust.failures' : 'cie.failures', 1, {
        [system + '.operation']: 'verify_federation_trust',
        [system + '.outcome']: 'federation',
      });
      for (const attributes of [
        { [system + '.operation']: 'private-profile' },
        { [system + '.outcome']: 'Private provider failure' },
        { [system + '.subject']: 'private-subject' },
        { [system + '.issuer']: 'https://private.example.test' },
        { [system + '.tenant']: 'private-tenant' },
        { [system + '.statement']: 'private-statement' },
      ])
        assert.throws(
          () =>
            telemetry.addCounter(
              system === 'spid' ? 'spid.handshakes' : 'cie.federation.checks',
              1,
              attributes,
            ),
          code('EK_CONFIG_INVALID'),
        );
      assert.throws(
        () =>
          createTelemetry({
            ...options(target.endpoint),
            labelValues: { [system + '.outcome']: ['Private provider failure'] },
          }),
        code('EK_CONFIG_INVALID'),
      );
    } finally {
      await telemetry.close();
      await target.close();
    }
  });

test('Private routing identities are restricted to routing spans and cannot become metric or configured dimensions', async () => {
  const target = await receiver(),
    telemetry = createTelemetry(options(target.endpoint));
  try {
    let effects = 0;
    for (const attributes of [
      { 'tenant.id': 'north' },
      { 'routing.operation': 'orders.read' },
      { 'routing.revision': 'revision-blue' },
      { 'routing.implementation': 'partner' },
      { 'routing.activation_generation': 1 },
    ]) {
      assert.throws(
        () => telemetry.addCounter('routing.counter', 1, attributes),
        code('EK_CONFIG_INVALID'),
      );
      assert.throws(
        () => telemetry.recordHistogram('routing.histogram', 1, attributes),
        code('EK_CONFIG_INVALID'),
      );
      assert.throws(
        () => telemetry.setGauge('routing.gauge', 1, attributes),
        code('EK_CONFIG_INVALID'),
      );
      await assert.rejects(
        telemetry.withSpan('unrelated.operation', () => ++effects, { attributes }),
        code('EK_CONFIG_INVALID'),
      );
      await assert.rejects(
        telemetry.measure('tenant.routing.operation', () => ++effects, { attributes }),
        code('EK_CONFIG_INVALID'),
      );
    }
    for (const attributes of [
      { 'tenant.id': 'x'.repeat(257) },
      { 'tenant.id': 'north\nprivate' },
      { 'routing.activation_generation': 1.5 },
    ])
      await assert.rejects(
        telemetry.withSpan('tenant.routing.operation', () => ++effects, { attributes }),
        code('EK_CONFIG_INVALID'),
      );
    for (const labelValues of [
      { 'routing.kind': ['private'] },
      { 'tenant.id': ['north'] },
      { 'routing.revision': ['blue'] },
    ])
      assert.throws(
        () => createTelemetry({ ...options(target.endpoint), labelValues }),
        code('EK_CONFIG_INVALID'),
      );
    assert.equal(effects, 0);
    assert.equal(
      await telemetry.withSpan('tenant.routing.operation', () => ++effects, {
        attributes: {
          'routing.kind': 'handler',
          'tenant.id': 'north',
          'routing.operation': 'orders.read',
          'routing.revision': 'blue',
          'routing.implementation': 'native',
          'routing.activation_generation': 1,
        },
      }),
      1,
    );
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('Kafka dimensions require approved catalogs, bounded partitions and fixed outcomes', async () => {
  const target = await receiver();
  const telemetry = createTelemetry({
    ...options(target.endpoint),
    labelValues: { 'kafka.cluster': ['owned'], 'kafka.topic': ['orders.created', 't'.repeat(249)] },
  });
  try {
    telemetry.addCounter('kafka.events', 1, {
      'kafka.cluster': 'owned',
      'kafka.outcome': 'offset-error',
    });
    telemetry.addCounter('kafka.records.confirmed', 1, {
      'kafka.cluster': 'owned',
      'kafka.topic': 't'.repeat(249),
    });
    telemetry.setGauge('kafka.consumer.lag.records', 2, {
      'kafka.cluster': 'owned',
      'kafka.topic': 'orders.created',
      'kafka.partition': 1023,
    });
    for (const attributes of [
      { 'kafka.cluster': 'unapproved' },
      { 'kafka.topic': 'unapproved' },
      { 'kafka.outcome': 'unapproved' },
      { 'kafka.partition': -1 },
      { 'kafka.partition': 1024 },
      { 'kafka.partition': 0.5 },
      { 'kafka.group': 'untrusted-group' },
      { tenant_id: 'untrusted-tenant' },
    ])
      assert.throws(
        () => telemetry.addCounter('kafka.events', 1, attributes),
        code('EK_CONFIG_INVALID'),
      );
  } finally {
    await telemetry.close();
    await target.close();
  }
});
interface Envelope {
  resourceSpans?: {
    resource: { attributes: unknown[] };
    scopeSpans: {
      spans: {
        name: string;
        traceId: string;
        spanId: string;
        parentSpanId?: string;
        status?: { code: number };
        attributes?: unknown[];
      }[];
    }[];
  }[];
  resourceMetrics?: {
    scopeMetrics: {
      metrics: {
        name: string;
        unit: string;
        histogram?: { dataPoints: { sum: number; explicitBounds: number[] }[] };
      }[];
    }[];
  }[];
}
async function receiver() {
  const data: { path: string; body: Envelope }[] = [];
  let behavior: 'ok' | 'error' | 'hang' = 'ok';
  const server = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    data.push({
      path: request.url!,
      body: JSON.parse(Buffer.concat(chunks).toString()) as Envelope,
    });
    if (behavior === 'hang') return;
    response.setHeader('content-type', 'application/json');
    response.statusCode = behavior === 'error' ? 400 : 200;
    response.end('{}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return {
    endpoint: `http://127.0.0.1:${address.port}`,
    data,
    mode(value: typeof behavior) {
      behavior = value;
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
const options = (endpoint: string): TelemetryOptions => ({
  service,
  endpoint,
  mode: 'standard',
  samplingRatio: 1,
  allowInsecureLoopback: true,
  exportTimeoutMs: 500,
  exportIntervalMs: 1000,
});

test('EK-OTEL-001 owned providers export actual SDK spans, metrics, resource metadata and explicit buckets', async () => {
  const target = await receiver();
  const globalTracer = trace.getTracerProvider(),
    globalMeter = metrics.getMeterProvider(),
    before = context.active();
  const telemetry = createTelemetry({
    ...options(target.endpoint),
    instanceId: 'instance-test',
    workload: { namespace: 'test', pod: 'example-pod', container: 'app', node: 'example-node' },
    labelValues: { route: ['/orders/:id'], 'dns.resolver': ['lab', 'os'] },
  });
  try {
    assert.equal(telemetry.resource()['process.pid'], process.pid);
    assert.equal(Object.isFrozen(telemetry.resource()), true);
    assert.equal(telemetry.status().globalProvider, false);
    assert.equal(telemetry.native().traces !== undefined, true);
    assert.equal(
      await telemetry.measure('orders.fetch', async () => {
        assert.match(telemetry.currentTraceId()!, /^[0-9a-f]{32}$/);
        assert.match(telemetry.traceHeaders().traceparent!, /^00-/);
        return telemetry.withSpan('repository.read', () => 42, {
          attributes: { 'db.system.name': 'postgresql' },
        });
      }),
      42,
    );
    telemetry.addCounter('application.requests', 2, { method: 'GET', route: '/orders/:id' });
    telemetry.recordHistogram('http.server.request.duration', 0.02, {
      method: 'GET',
      route: '/orders/:id',
      status_code: 200,
    });
    const readinessDurations = [
      'cache.get.duration',
      'cache.set.duration',
      'cache.delete.duration',
      'health.ready.duration',
      'messaging.publish.duration',
      'messaging.subscribe.duration',
      'messaging.health.duration',
      'messaging.process.duration',
      'arkenivajs.socket.operation.duration',
      'arkenivajs.socket.tls.handshake.duration',
    ];
    for (const name of readinessDurations) telemetry.recordHistogram(name, 0.002);
    telemetry.recordHistogram('dns.duration.ms', 2, {
      'dns.operation': 'resolve',
      'dns.type': 'A',
      'dns.resolver': 'lab',
      'dns.outcome': 'ok',
    });
    assert.throws(
      () =>
        telemetry.recordHistogram('dns.duration.ms', 2, {
          'dns.operation': 'resolve',
          'dns.type': 'A',
          'dns.resolver': 'unapproved',
          'dns.outcome': 'ok',
        }),
      code('EK_CONFIG_INVALID'),
    );
    assert.throws(
      () => telemetry.addCounter('http.server.active_requests', 1),
      code('EK_CONFIG_INVALID'),
    );
    telemetry.recordHistogram('constructor', 1);
    telemetry.setGauge('http.server.active_requests', 1, { route: '/orders/:id', method: 'GET' });
    telemetry.setGauge('http.server.active_requests', 0, { route: '/orders/:id', method: 'GET' });
    assert.throws(
      () => telemetry.setGauge('http.server.active_requests', -1),
      code('EK_CONFIG_INVALID'),
    );
    telemetry.setGauge('arkenivajs.process.memory.rss', process.memoryUsage().rss, {
      service: service.name,
    });
    await telemetry.flush();
    assert.ok(target.data.some((entry) => entry.path === '/v1/metrics'));
    const exportedMetrics = target.data
      .flatMap((entry) => entry.body.resourceMetrics ?? [])
      .flatMap((group) => group.scopeMetrics.flatMap((scope) => scope.metrics));
    for (const name of readinessDurations) {
      const metric = exportedMetrics.find((entry) => entry.name === name);
      assert.ok(metric, 'The SDK must export each extension duration histogram');
      assert.equal(metric.unit, 's');
      assert.equal(metric.histogram?.dataPoints[0]?.sum, 0.002);
      assert.deepEqual(metric.histogram?.dataPoints[0]?.explicitBounds, DURATION_BUCKETS_SECONDS);
    }
    const dnsMetric = exportedMetrics.find((entry) => entry.name === 'dns.duration.ms');
    assert.equal(dnsMetric?.unit, 'ms');
    assert.equal(dnsMetric?.histogram?.dataPoints[0]?.sum, 2);
    const spans = target.data
      .flatMap((entry) => entry.body.resourceSpans ?? [])
      .flatMap((group) => group.scopeSpans.flatMap((scope) => scope.spans));
    const outer = spans.find((span) => span.name === 'orders.fetch')!,
      inner = spans.find((span) => span.name === 'repository.read')!;
    assert.ok(outer && inner);
    assert.equal(inner.parentSpanId, outer.spanId);
    assert.equal(inner.traceId, outer.traceId);
    const wire = JSON.stringify(target.data);
    assert.ok(wire.includes('http.server.active_requests') && wire.includes('"isMonotonic":false'));
    for (const value of [
      'example-pod',
      'example-node',
      'deployment.environment.name',
      'service.instance.id',
      'instance-test',
      'application.requests',
    ])
      assert.ok(wire.includes(value));
    assert.ok(wire.includes(JSON.stringify([...DURATION_BUCKETS_SECONDS])));
    assert.equal(telemetry.stats().spansStarted, 2);
    assert.equal(telemetry.stats().spansEnded, 2);
    assert.equal(telemetry.stats().pendingSpans, 0);
    assert.equal(trace.getTracerProvider(), globalTracer);
    assert.equal(metrics.getMeterProvider(), globalMeter);
    assert.equal(context.active(), before);
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('EK-OTEL-001 W3C propagation preserves independent async parents and ignores baggage as identity', async () => {
  const target = await receiver();
  const telemetry = createTelemetry(options(target.endpoint));
  const first = '1234567890abcdef1234567890abcdef',
    second = 'abcdef1234567890abcdef1234567890';
  try {
    await Promise.all(
      [first, second].map((id) =>
        telemetry.withRemoteContext(
          {
            traceparent: `00-${id}-1234567890abcdef-01`,
            tracestate: 'vendor=example',
            baggage: 'tenant_id=fake-tenant',
          },
          () =>
            telemetry.withSpan('request.execute', async () => {
              await delay(5);
              assert.equal(telemetry.currentTraceId(), id);
              assert.ok(!JSON.stringify(telemetry.traceHeaders()).includes('tenant'));
            }),
        ),
      ),
    );
    assert.equal(telemetry.currentTraceId(), undefined);
    assert.deepEqual(telemetry.traceHeaders(), {});
    telemetry.withRemoteContext(
      { traceparent: '00-' + '0'.repeat(32) + '-1234567890abcdef-01' },
      () => assert.equal(telemetry.currentTraceId(), undefined),
    );
    await telemetry.flush();
    const wire = JSON.stringify(target.data);
    assert.ok(wire.includes(first) && wire.includes(second));
    assert.ok(!wire.includes('fake-tenant'));
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('EK-OTEL-001 telemetry always preserves business values and original exceptions without secret-bearing span events', async () => {
  const target = await receiver();
  const telemetry = createTelemetry({ ...options(target.endpoint), maxSeriesPerInstrument: 1 });
  try {
    const failure = new KitError({
      code: 'EK_DATABASE_QUERY',
      message: 'fake-private-database-token',
    });
    await assert.rejects(
      telemetry.measure('first', () => {
        throw failure;
      }),
      (error) => error === failure,
    );
    assert.equal(await telemetry.measure('second', () => 'business-result'), 'business-result');
    assert.equal(telemetry.stats().droppedMetrics, 1);
    await telemetry.flush();
    const wire = JSON.stringify(target.data);
    assert.ok(!wire.includes('fake-private-database-token'));
    assert.ok(wire.includes('EK_DATABASE_QUERY'));
    await assert.rejects(telemetry.withSpan('bad', null as never), code('EK_CONFIG_INVALID'));
    await assert.rejects(telemetry.measure('bad', null as never), code('EK_CONFIG_INVALID'));
    assert.throws(() => telemetry.withRemoteContext({}, null as never), code('EK_CONFIG_INVALID'));
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('EK-OTEL-001 metric inputs reject unsafe labels, changing kinds and bounded cardinality/instrument exhaustion', async () => {
  const target = await receiver();
  const telemetry = createTelemetry({
    ...options(target.endpoint),
    maxInstruments: 2,
    maxSeriesPerInstrument: 1,
  });
  try {
    for (const value of [NaN, Infinity, -1])
      assert.throws(() => telemetry.addCounter('count', value), code('EK_CONFIG_INVALID'));
    for (const attrs of [
      { tenant_id: 'fake' },
      { requestId: 'fake' },
      { route: '/raw/123' },
      { method: 'CUSTOM' },
      { status_code: 600 },
      { service: 'other' },
      { state: 'fake' },
      { method: [] },
      3,
      null,
      { method: 'GET', a: 1, b: 1, c: 1, d: 1, e: 1, f: 1, g: 1, h: 1 },
    ])
      assert.throws(
        () => telemetry.addCounter('count', 1, attrs as never),
        code('EK_CONFIG_INVALID'),
      );
    for (const name of ['', 'bad name', 'x'.repeat(129)])
      assert.throws(() => telemetry.setGauge(name, 1), code('EK_CONFIG_INVALID'));
    telemetry.addCounter('count', 0, { method: 'GET' });
    assert.throws(
      () => telemetry.addCounter('count', 1, { method: 'POST' }),
      code('EK_CONFIG_INVALID'),
    );
    assert.throws(
      () => telemetry.setGauge('count', 1, { method: 'GET' }),
      code('EK_CONFIG_INVALID'),
    );
    telemetry.recordHistogram('size', -1);
    assert.throws(() => telemetry.recordHistogram('size', NaN), code('EK_CONFIG_INVALID'));
    assert.throws(() => telemetry.setGauge('third', 1), code('EK_CONFIG_INVALID'));
    assert.equal(telemetry.stats().instruments, 2);
    assert.equal(telemetry.stats().metricSeries, 2);
    await assert.rejects(
      telemetry.withSpan('bad operation', () => 1),
      code('EK_CONFIG_INVALID'),
    );
    await assert.rejects(
      telemetry.measure('bad operation', () => 1),
      code('EK_CONFIG_INVALID'),
    );
    await assert.rejects(
      telemetry.measure('valid', () => 1, { attributes: { tenant_id: 'fake' } }),
      code('EK_CONFIG_INVALID'),
    );
  } finally {
    await telemetry.close();
    await target.close();
  }
});

test('EK-OTEL-001 queue saturation and active-span bounds drop diagnostics while work continues', async () => {
  const target = await receiver();
  target.mode('hang');
  const telemetry = createTelemetry({
    ...options(target.endpoint),
    spanQueueCapacity: 1,
    maxActiveSpans: 1,
    exportTimeoutMs: 100,
  });
  try {
    await telemetry.withSpan('outer', () => telemetry.withSpan('inner', () => 'ok'));
    await telemetry.withSpan('next', () => 1);
    assert.ok(telemetry.stats().droppedSpans >= 2);
    assert.ok(telemetry.stats().pendingSpans <= 1);
    assert.equal(telemetry.stats().activeSpans, 0);
    await assert.rejects(telemetry.flush({ timeoutMs: 20 }), code('EK_TIMEOUT'));
    await assert.rejects(telemetry.flush({ signal: AbortSignal.abort() }), code('EK_ABORTED'));
  } finally {
    await telemetry.close().catch(() => undefined);
    await target.close();
  }
});

test('EK-OTEL-001 rejected exporters report typed failures without altering completed work', async () => {
  const target = await receiver();
  target.mode('error');
  const telemetry = createTelemetry(options(target.endpoint));
  try {
    assert.equal(await telemetry.measure('completed', () => 7), 7);
    await assert.rejects(
      telemetry.flush(),
      (error) =>
        error instanceof KitError && ['EK_BACKEND_UNAVAILABLE', 'EK_TIMEOUT'].includes(error.code),
    );
    assert.ok(telemetry.stats().exportFailures > 0);
  } finally {
    await telemetry.close().catch(() => undefined);
    await target.close();
  }
});

test('Telemetry invalid flush and close deadlines leave owned providers open and perform no exporter I/O', async () => {
  const target = await receiver(),
    telemetry = createTelemetry({ ...options(target.endpoint), exportIntervalMs: 60000 });
  try {
    await telemetry.withSpan('pending.before.validation', () => 42);
    telemetry.addCounter('validation.pending', 1);
    for (const timeoutMs of [0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      await assert.rejects(telemetry.flush({ timeoutMs }), code('EK_CONFIG_INVALID'));
      await assert.rejects(telemetry.close({ timeoutMs }), code('EK_CONFIG_INVALID'));
      assert.ok(telemetry.native().traces);
      assert.equal(await telemetry.measure('still.open', () => 42), 42);
    }
    await delay(20);
    assert.equal(target.data.length, 0);
    await telemetry.flush({ timeoutMs: 2000 });
    assert.ok(target.data.some((entry) => entry.path === '/v1/traces'));
    assert.ok(target.data.some((entry) => entry.path === '/v1/metrics'));
  } finally {
    try {
      await telemetry.close();
    } finally {
      await target.close();
    }
  }
});

test('Telemetry deadline captures reject accessors and proxies without effects while accepting actual native cancellation', async () => {
  const telemetry = createTelemetry({ service, mode: 'off' });
  let effects = 0;
  const accessor = (key: string) =>
    Object.defineProperty({}, key, {
      enumerable: true,
      get() {
        effects++;
        return key === 'timeoutMs' ? 100 : new AbortController().signal;
      },
    });
  const proxy = new Proxy(
    { timeoutMs: 100 },
    {
      getPrototypeOf(target) {
        effects++;
        return Reflect.getPrototypeOf(target);
      },
      getOwnPropertyDescriptor(target, key) {
        effects++;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      get(target, key, receiver) {
        effects++;
        return Reflect.get(target, key, receiver);
      },
    },
  );
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  try {
    for (const method of ['flush', 'close'] as const)
      for (const request of [
        accessor('timeoutMs'),
        accessor('signal'),
        proxy,
        revoked.proxy,
        { signal: { aborted: false } },
        { timeoutMs: null },
        null,
        [],
      ])
        await assert.rejects(telemetry[method](request as never), code('EK_CONFIG_INVALID'));
    assert.equal(effects, 0);
    assert.equal(await telemetry.measure('after.invalid.options', () => 7), 7);
    await assert.rejects(telemetry.flush({ signal: AbortSignal.abort() }), code('EK_ABORTED'));
    await telemetry.flush({ timeoutMs: undefined, signal: new AbortController().signal } as never);
    const ignored = Object.defineProperty({ timeoutMs: 100 }, 'unrelated', {
      enumerable: true,
      get() {
        effects++;
        throw new Error('Unrelated options must not execute');
      },
    });
    await telemetry.flush(ignored);
    assert.equal(effects, 0);
  } finally {
    await telemetry.close();
  }
});

test('EK-OTEL-001 off, minimal and zero sampling modes expose actual configuration and close resources', async () => {
  const off = createTelemetry({ service, mode: 'off' });
  assert.deepEqual(off.status(), {
    mode: 'off',
    metrics: false,
    tracing: false,
    globalProvider: false,
  });
  off.addCounter('ignored', NaN, { tenant_id: 'not-exported' });
  assert.equal(await off.measure('ignored', () => 3), 3);
  assert.equal(await off.withSpan('ignored', () => 4), 4);
  await off.flush();
  const closing = off.close();
  assert.equal(off.close(), closing);
  await closing;
  for (const work of [
    () => off.addCounter('x', 1),
    () => off.native(),
    () => off.traceHeaders(),
    () => off.currentTraceId(),
    () => off.withRemoteContext({}, () => 1),
  ])
    assert.throws(work, code('EK_RESOURCE_CLOSED'));
  await assert.rejects(
    off.measure('x', () => 1),
    code('EK_RESOURCE_CLOSED'),
  );
  await assert.rejects(off.flush(), code('EK_RESOURCE_CLOSED'));
  const target = await receiver();
  for (const mode of ['minimal', 'standard'] as const) {
    const telemetry = createTelemetry({ ...options(target.endpoint), mode, samplingRatio: 0 });
    try {
      await telemetry.measure('sampled.out', () => 1);
      await telemetry.flush();
    } finally {
      await telemetry.close();
    }
  }
  assert.ok(!target.data.some((entry) => entry.path === '/v1/traces'));
  await target.close();
});

test('EK-OTEL-001 close ends active spans once and rejects new work while callback cleanup remains independent', async () => {
  const target = await receiver();
  const telemetry = createTelemetry(options(target.endpoint));
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const running = telemetry.withSpan('active', async () => {
    await gate;
    return 5;
  });
  await telemetry.close();
  release();
  assert.equal(await running, 5);
  assert.equal(telemetry.stats().spansEnded, 1);
  assert.equal(telemetry.stats().activeSpans, 0);
  await target.close();
});

test('EK-OTEL-001 invalid resource/export policies fail before opening resources', () => {
  for (const partial of [
    { mode: 'bad' },
    { samplingRatio: NaN },
    { samplingRatio: 2 },
    { exportTimeoutMs: 0 },
    { exportIntervalMs: 1 },
    { spanQueueCapacity: 0 },
    { maxActiveSpans: 0 },
    { maxInstruments: 0 },
    { maxSeriesPerInstrument: 0 },
    { instanceId: 'bad id' },
    { workload: { namespace: 'bad namespace' } },
    { workload: { unexpected: 'value' } },
    { labelValues: { tenant_id: ['bad'] } },
    { labelValues: { route: [] } },
    { labelValues: { route: [null] } },
    { endpoint: 'https://user:fake@collector.invalid' },
    { endpoint: 'http://169.254.169.254' },
    { endpoint: 'https://collector.invalid/path' },
    { endpoint: 'https://collector.invalid/?bad' },
    { endpoint: 'bad' },
    { allowInsecureLoopback: 'yes' },
    { service: { ...service, name: 'Bad service' } },
    { service: { ...service, version: 'no-version' } },
  ])
    assert.throws(
      () =>
        createTelemetry({ ...options('http://127.0.0.1:4318'), ...partial } as TelemetryOptions),
      code('EK_CONFIG_INVALID'),
    );
  assert.throws(
    () =>
      createTelemetry({
        service: { ...service, environment: 'production' },
        endpoint: 'http://127.0.0.1:4318',
        allowInsecureLoopback: true,
      }),
    code('EK_CONFIG_INVALID'),
  );
});

const quiet = (): Logger => {
  const log = {
    trace() {},
    debug() {},
    info() {},
    warn() {},
    error() {},
    fatal() {},
    setLevel() {},
    flush: async () => {},
    child: () => log,
  };
  return log;
};
const logging: Plugin = {
  id: 'logging',
  version: '1.0.0',
  capabilities: new Set(['logger']),
  init(ctx) {
    ctx.provide(COMPONENTS.logger, quiet());
  },
  close() {},
};
test('EK-OTEL-001 reused plugin factories provide independent application instances without global SDK replacement', async () => {
  const plugin = telemetryPlugin();
  const first = await createApplication({ service, plugins: [logging, plugin] });
  const second = await createApplication({ service, plugins: [logging, plugin] });
  try {
    await first.start();
    await second.start();
    assert.notEqual(first.telemetry, second.telemetry);
    await first.stop();
    assert.equal(await second.telemetry.measure('still.available', () => 9), 9);
  } finally {
    await first.stop();
    await second.stop();
  }
});

test('EK-DB-004 root database names permit bounded pool metrics and fixed SQL operation labels', async () => {
  const target = await receiver();
  const driver: Plugin = {
    id: 'database-test-port',
    version: '1.0.0',
    capabilities: new Set(['database.postgresql']),
    init() {},
    close() {},
  };
  const app = await createApplication({
    service,
    telemetry: { mode: 'standard', samplingRatio: 1 },
    databases: { main: { driver: 'postgresql' }, secondary: { driver: 'postgresql' } },
    plugins: [
      logging,
      driver,
      telemetryPlugin({
        endpoint: target.endpoint,
        allowInsecureLoopback: true,
        exportTimeoutMs: 500,
      }),
    ],
  });
  try {
    await app.start();
    assert.equal(
      await app.telemetry.withSpan('db.client.operation', () => 42, {
        attributes: { 'db.system.name': 'postgresql', 'db.operation.name': 'query' },
      }),
      42,
    );
    app.telemetry.recordHistogram('db.client.operation.duration', 0.002, {
      'db.system.name': 'postgresql',
      'db.operation.name': 'execute',
    });
    for (const operation of ['get', 'set', 'del', 'increment', 'publish']) {
      await app.telemetry.withSpan('db.client.operation', () => 1, {
        attributes: { 'db.system.name': 'redis', 'db.operation.name': operation },
      });
      app.telemetry.recordHistogram('db.client.operation.duration', 0.001, {
        'db.system.name': 'redis',
        'db.operation.name': operation,
      });
    }
    for (const operation of [
      'get',
      'put',
      'delete',
      'watch',
      'grantLease',
      'keepAlive',
      'revoke',
      'compareAndSwap',
    ]) {
      await app.telemetry.withSpan('db.client.operation', () => 1, {
        attributes: { 'db.system.name': 'etcd', 'db.operation.name': operation },
      });
      app.telemetry.recordHistogram('db.client.operation.duration', 0.001, {
        'db.system.name': 'etcd',
        'db.operation.name': operation,
      });
    }
    for (const operation of [
      'findOne',
      'findMany',
      'insertOne',
      'updateOne',
      'deleteOne',
      'aggregate',
      'withTransaction',
    ]) {
      await app.telemetry.withSpan('db.client.operation', () => 1, {
        attributes: { 'db.system.name': 'mongodb', 'db.operation.name': operation },
      });
      app.telemetry.recordHistogram('db.client.operation.duration', 0.001, {
        'db.system.name': 'mongodb',
        'db.operation.name': operation,
      });
    }
    app.telemetry.recordHistogram('arkenivajs.db.pool.acquire.duration', 0.001, {
      pool: 'main',
      driver: 'postgresql',
    });
    app.telemetry.setGauge('arkenivajs.db.pool.active', 1, { pool: 'main', driver: 'postgresql' });
    app.telemetry.setGauge('arkenivajs.db.pool.idle', 0, {
      pool: 'secondary',
      driver: 'postgresql',
    });
    assert.throws(
      () =>
        app.telemetry.setGauge('arkenivajs.db.pool.active', 1, {
          pool: 'request-controlled',
          driver: 'postgresql',
        }),
      code('EK_CONFIG_INVALID'),
    );
    assert.throws(
      () =>
        app.telemetry.recordHistogram('db.client.operation.duration', 1, {
          'db.operation.name': 'arbitrary SQL',
        }),
      code('EK_CONFIG_INVALID'),
    );
    await app.telemetry.flush();
    const body = JSON.stringify(target.data);
    for (const expected of [
      'db.client.operation.duration',
      'arkenivajs.db.pool.acquire.duration',
      'arkenivajs.db.pool.active',
      'arkenivajs.db.pool.idle',
      '{connection}',
      'redis',
      'increment',
      'publish',
      'etcd',
      'grantLease',
      'compareAndSwap',
      'mongodb',
      'findMany',
      'withTransaction',
    ])
      assert.ok(body.includes(expected));
    assert.equal((app.telemetry as ManagedTelemetry).stats().exportFailures, 0);
  } finally {
    await app.stop();
    await target.close();
  }
});
