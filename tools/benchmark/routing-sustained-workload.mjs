// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { createReadStream } from 'node:fs';
import { join } from 'node:path';
import { request } from 'node:https';
import { createHash } from 'node:crypto';
import {
  ROUTING_COMPARISON,
  calculatePath,
  capabilitiesPath,
  nativeRouting,
  routingCorpus,
  routingRequest,
  verifyRouting,
} from './routing-workload.mjs';
import {
  routingSustainedPrivateValues,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';

/** This thin application factory reuses the existing fixed corpus through public plugins only. */
export async function createRoutingSustainedServer(fixture, mode, output) {
  if (mode === 'BASELINE') return nativeRouting(fixture);
  assert.ok(['FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const [
    { createApplication, COMPONENTS },
    { apiPlugin },
    { securityPlugin },
    { loggingPlugin },
    { meteringPlugin },
    { tenantRoutingPlugin, TENANT_ROUTING_CAPABILITY },
  ] = await Promise.all([
    import('@arkenivajs/core'),
    import('@arkenivajs/api'),
    import('@arkenivajs/security'),
    import('@arkenivajs/logging'),
    import('@arkenivajs/metering'),
    import('@arkenivajs/tenant-routing'),
  ]);
  const corpus = routingCorpus(fixture),
    metered = ['STANDARD', 'DETAILED'].includes(mode),
    privateValues = routingSustainedPrivateValues(fixture),
    meterFile = mode.toLowerCase() + '-usage.jsonl';
  let logTail = '',
    logViolations = 0,
    app;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      try {
        assert.ok(chunk.length <= 65536);
        const text = logTail + chunk.toString('utf8');
        assertRoutingPrivacy(text, privateValues);
        logTail = text.slice(-Math.max(...privateValues.map((item) => item.length)));
      } catch {
        logViolations++;
      }
      done();
    },
  });
  try {
    const plugins = [
      loggingPlugin({ destination: sink }),
      securityPlugin({
        allowInsecureLoopback: true,
        jwksUrl: fixture.issuer + '/keys',
        authorizeTenant: (_identity, tenant) =>
          [fixture.tenant, fixture.otherTenant, fixture.emptyTenant].includes(tenant),
      }),
      ...(metered ? [meteringPlugin({ workspace: output, dependencies: ['telemetry'] })] : []),
      apiPlugin({ dependencies: ['security', ...(metered ? ['telemetry', 'metering'] : [])] }),
      tenantRoutingPlugin({
        registry: { loadSnapshot: async () => corpus.registry },
        handlers: corpus.handlers,
        authorize: corpus.authorize,
        activation: 'startup',
        maxCapabilities: 1,
      }),
      {
        id: 'routing-sustained-probe',
        version: '0.1.0',
        capabilities: new Set(),
        dependencies: ['tenant-routing', 'api', 'security', ...(metered ? ['metering'] : [])],
        init(context) {
          const routing = context.require(TENANT_ROUTING_CAPABILITY),
            auth = context.require(COMPONENTS.auth);
          context.provide(ROUTING_COMPARISON, {
            api: context.require(COMPONENTS.api),
            stats: corpus.stats,
            registry: corpus.registry,
            resolution: async (token) =>
              routing.api.resolve(
                'orders.calculate',
                auth.tenantFrom(await auth.verifyBearer('Bearer ' + token)),
              ),
            ...(metered ? { meter: context.require(COMPONENTS.meter) } : {}),
          });
        },
        close() {},
      },
    ];
    if (metered) {
      const { telemetryPlugin } = await import('@arkenivajs/telemetry');
      // The controller supplies its one owned collector endpoint as trusted fixture data.
      plugins.push(
        telemetryPlugin({
          endpoint: fixture.collectorEndpoint,
          allowInsecureLoopback: true,
          exportIntervalMs: 60000,
          exportTimeoutMs: 3000,
          labelValues: {
            route: [
              calculatePath,
              capabilitiesPath,
              '/api/order-status',
              '/api/denied',
              'unmatched',
            ],
          },
        }),
      );
    }
    app = await createApplication({
      service: { name: 'tenant-routing-sustained', version: '1.0.0', environment: 'test' },
      http: {
        host: '127.0.0.1',
        port: 0,
        protocol: 'https',
        tls: { privateKeyFile: fixture.privateKeyFile, certificateFile: fixture.certificateFile },
      },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      ...(metered
        ? {
            metering: { enabled: true, exporter: 'jsonl', path: meterFile },
            telemetry: { mode: mode.toLowerCase(), samplingRatio: mode === 'STANDARD' ? 0.1 : 1 },
          }
        : {}),
      plugins,
    });
    await app.start();
    const service = app.resolve(ROUTING_COMPARISON);
    return {
      ...service,
      meterFile: metered ? join(output, meterFile) : null,
      async flush() {
        await service.meter?.flush();
        if (metered) await app.telemetry.flush();
        assert.equal(logViolations, 0, 'Private input reached the routing log sink');
        const sdk = metered ? app.telemetry.stats() : null;
        if (sdk) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(sdk[key], 0);
          assert.ok(sdk.metricSeries > 0, 'Instrumented routing must export actual SDK metrics');
        }
        return sdk;
      },
      async close() {
        try {
          await app.stop();
        } finally {
          sink.destroy();
        }
      },
    };
  } catch (error) {
    try {
      await app?.stop();
    } finally {
      sink.destroy();
    }
    throw error;
  }
}

/** A fresh HTTPS operation always uses the existing verified request and fixed local catalog. */
export async function routingSustainedCycle(service, fixture, scenario, tenantIndex) {
  assert.ok([0, 1].includes(tenantIndex));
  const token = tenantIndex ? fixture.otherToken : fixture.token;
  let response;
  if (scenario === 'local-dispatch') {
    response = await routingRequest(
      service,
      fixture,
      '/api/orders/' + (tenantIndex ? fixture.otherRow : fixture.row) + '/calculate',
      {
        token,
        method: 'POST',
        body: {
          amount: 7,
          tenantHint: fixture.otherTenant,
          implementationHint: fixture.implementationHint,
        },
      },
    );
    assert.deepEqual(response.body, { found: true, total: tenantIndex ? 21 : 14 });
  } else if (scenario === 'capability-discovery') {
    response = await routingRequest(service, fixture, capabilitiesPath, { token });
    assert.deepEqual(response.body, {
      schemaVersion: '1.0.0',
      revision: 'routing-comparison-content',
      activationGeneration: 7,
      capabilities: [
        {
          operationId: 'orders.calculate',
          method: 'POST',
          path: calculatePath,
          label: 'Calculate an order',
        },
      ],
    });
    assert.equal(response.headers['cache-control'], 'private, no-store');
    assert.match(response.headers.vary, /Authorization/i);
  } else {
    assert.equal(scenario, 'authorized-status');
    response = await routingRequest(service, fixture, '/api/order-status', {
      token: tenantIndex ? fixture.otherExpandedToken : fixture.expandedToken,
    });
    assert.deepEqual(response.body, { ready: true });
  }
  assert.equal(response.status, 200, 'The routing operation must succeed');
}

async function rejectTls(service, fixture, kind) {
  let outgoing, socket;
  const closed = new Promise((resolve) => {
    outgoing = request(new URL('/api/order-status', service.api.address()), {
      agent: false,
      ca: kind === 'untrusted' ? [] : Buffer.from(fixture.ca, 'base64'),
      ...(kind === 'wrong-name' ? { servername: 'wrong.invalid' } : {}),
      signal: AbortSignal.timeout(3000),
      headers: { authorization: 'Bearer ' + fixture.expandedToken },
    });
    outgoing.once('socket', (value) => {
      socket = value;
      socket.once('close', resolve);
    });
    outgoing.once('error', () => {
      if (!socket) resolve();
    });
  });
  try {
    await assert.rejects(
      new Promise((resolve, reject) => {
        outgoing.once('response', (response) => {
          response.resume();
          resolve();
        });
        outgoing.once('error', reject);
        outgoing.end();
      }),
      (error) =>
        kind === 'wrong-name'
          ? error.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
          : [
              'DEPTH_ZERO_SELF_SIGNED_CERT',
              'SELF_SIGNED_CERT_IN_CHAIN',
              'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
            ].includes(error.code),
    );
  } finally {
    outgoing.destroy();
    await closed;
  }
}

export async function verifyRoutingSustained(service, fixture) {
  const verification = await verifyRouting(service, fixture),
    before = service.stats();
  await rejectTls(service, fixture, 'wrong-name');
  await rejectTls(service, fixture, 'untrusted');
  assert.deepEqual(service.stats(), before, 'Rejected TLS must execute no business handler');
  return { ...verification, wrongHostnameRejected: true, untrustedCertificateRejected: true };
}

/** Parse actual bounded private usage rows; correlate IDs without returning private event bodies. */
export async function routingSustainedUsage(service, fixture) {
  const expectedChildren = Object.values(service.stats()).reduce((sum, value) => sum + value, 0);
  if (!service.meter)
    return {
      enabled: false,
      expectedChildren,
      actualChildren: null,
      duplicateChildByteCounters: null,
    };
  await service.meter.flush();
  const { parseMeteringEvent } = await import('@arkenivajs/metering'),
    parents = new Map(),
    children = [],
    ids = new Set(),
    digest = createHash('sha256');
  let bytes = 0,
    tail = '',
    rows = 0;
  const check = (line) => {
    if (!line) return;
    assertRoutingPrivacy(line, routingSustainedPrivateValues(fixture));
    assert.doesNotMatch(line, /implementationId|registryRevision|registryActivationGeneration/);
    const event = parseMeteringEvent(JSON.parse(line));
    assert.equal(ids.has(event.operationId), false, 'Duplicate technical usage event');
    ids.add(event.operationId);
    rows++;
    assert.ok(rows <= 50000);
    if (event.operation === 'http.request') parents.set(event.operationId, event);
    else if (event.operation.startsWith('orders.')) {
      assert.equal(event.counters['tenant.routing.operations']?.value, 1);
      assert.ok(Object.values(event.counters).every((counter) => counter.unit !== 'bytes'));
      assert.equal(event.status, 'ok');
      assert.equal(event.quality.complete, true);
      children.push(event);
    }
  };
  for await (const chunk of createReadStream(service.meterFile, {
    encoding: 'utf8',
    highWaterMark: 65536,
  })) {
    digest.update(chunk, 'utf8');
    bytes += Buffer.byteLength(chunk);
    assert.ok(bytes <= 67108864);
    tail += chunk;
    const lines = tail.split('\n');
    tail = lines.pop();
    for (const line of lines) {
      assert.ok(Buffer.byteLength(line) <= 65536);
      check(line);
    }
    assert.ok(Buffer.byteLength(tail) <= 65536);
  }
  check(tail);
  assert.equal(children.length, expectedChildren);
  assert.equal(new Set(children.map((event) => event.tenantId)).size, 2);
  for (const child of children) {
    const parent = parents.get(child.parentOperationId);
    assert.ok(parent);
    assert.equal(parent.tenantId, child.tenantId);
    assert.equal(parent.requestId, child.requestId);
  }
  const quality = service.meter.stats();
  assert.equal(service.meter.snapshot().activeSessions, 0);
  for (const name of ['dropped', 'failedExports', 'queueDepth']) assert.equal(quality[name], 0);
  assert.equal(quality.exported, quality.enqueued);
  assert.equal(rows, quality.exported);
  return {
    enabled: true,
    expectedChildren,
    actualChildren: children.length,
    httpParents: parents.size,
    rows,
    bytes,
    sha256: digest.digest('hex'),
    duplicateChildByteCounters: 0,
    quality,
  };
}

export function assertRoutingHandlerDelta(before, after, scenario, successes) {
  const expected = { north: 0, south: 0, status: 0, denied: 0 };
  if (scenario === 'local-dispatch') {
    expected.north = successes[0];
    expected.south = successes[1];
  } else if (scenario === 'authorized-status') expected.status = successes[0] + successes[1];
  else assert.equal(scenario, 'capability-discovery');
  for (const name of Object.keys(expected))
    assert.equal(
      after[name] - before[name],
      expected[name],
      'Independent routing handler counts differ from completed traffic',
    );
}
