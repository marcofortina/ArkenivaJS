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
  routingRequest,
} from './routing-workload.mjs';
import { routingScaleCorpus, routingScalePrivateValues } from './routing-scale-corpus.mjs';
import { fixtureAdmission } from './fixture-admission.mjs';
import { nativeRoutingScale } from './routing-scale-native.mjs';
import { assertRoutingPrivacy } from './routing-sustained-fixture.mjs';

/** This thin application factory reuses the existing fixed corpus through public plugins only. */
export async function createRoutingScaleServer(fixture, mode, output, size) {
  if (mode === 'BASELINE') return nativeRoutingScale(fixture, size);
  assert.ok(['FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const [
    { createApplication, COMPONENTS },
    { apiPlugin },
    { securityPlugin },
    { loggingPlugin },
    { meteringPlugin },
    { tenantRoutingPlugin },
  ] = await Promise.all([
    import('@arkenivajs/core'),
    import('@arkenivajs/api'),
    import('@arkenivajs/security'),
    import('@arkenivajs/logging'),
    import('@arkenivajs/metering'),
    import('@arkenivajs/tenant-routing'),
  ]);
  const corpus = routingScaleCorpus(fixture, size),
    metered = ['STANDARD', 'DETAILED'].includes(mode),
    privateValues = routingScalePrivateValues(fixture),
    meterFile = mode.toLowerCase() + '-usage.jsonl';
  let logTail = '',
    logViolations = 0,
    app,
    providerLoadCount = 0;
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
          corpus.tenants.has(tenant) || [fixture.otherTenant, fixture.emptyTenant].includes(tenant),
      }),
      ...(metered ? [meteringPlugin({ workspace: output, dependencies: ['telemetry'] })] : []),
      apiPlugin({ dependencies: ['security', ...(metered ? ['telemetry', 'metering'] : [])] }),
      fixtureAdmission(COMPONENTS.api, 'routing'),
      tenantRoutingPlugin({
        registry: {
          loadSnapshot: async () => {
            providerLoadCount++;
            return corpus.registry;
          },
        },
        handlers: corpus.handlers,
        authorize: () => true,
        activation: 'startup',
        maxCapabilities: 1,
      }),
      {
        id: 'routing-scale-probe',
        version: '0.1.0',
        capabilities: new Set(),
        dependencies: ['tenant-routing', 'api', 'security', ...(metered ? ['metering'] : [])],
        init(context) {
          context.provide(ROUTING_COMPARISON, {
            api: context.require(COMPONENTS.api),
            stats: corpus.stats,
            registry: corpus.registry,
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
      service: { name: 'tenant-routing-scale', version: '1.0.0', environment: 'test' },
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
      size,
      providerLoadCount: () => providerLoadCount,
      nativeMapBuildCount: null,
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

/** One valid fixed local operation; the one-binding case always uses its sole bound actor. */
export async function routingScaleCycle(service, fixture, tenantIndex) {
  assert.ok([0, 1].includes(tenantIndex));
  const last = service.size > 1 && tenantIndex === 1;
  const result = await routingRequest(
    service,
    fixture,
    '/api/orders/' + (last ? fixture.otherRow : fixture.row) + '/calculate',
    {
      method: 'POST',
      token: last ? fixture.otherToken : fixture.token,
      body: {
        amount: 7,
        tenantHint: fixture.otherTenant,
        implementationHint: fixture.implementationHint,
      },
    },
  );
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { found: true, total: last ? 21 : 14 });
}

async function rejectScaleTls(service, fixture, trusted) {
  let socket;
  const outgoing = request(new URL(capabilitiesPath, service.api.address()), {
    agent: false,
    ca: trusted ? Buffer.from(fixture.ca, 'base64') : [],
    ...(trusted ? { servername: 'wrong.invalid' } : {}),
    signal: AbortSignal.timeout(3000),
  });
  const closed = new Promise((done) => {
    outgoing.once('socket', (value) => {
      socket = value;
      socket.once('close', done);
    });
    outgoing.once('error', () => {
      if (!socket) done();
    });
  });
  try {
    await assert.rejects(
      new Promise((done, fail) => {
        outgoing.once('response', (response) => {
          response.resume();
          done();
        });
        outgoing.once('error', fail);
        outgoing.end();
      }),
    );
  } finally {
    outgoing.destroy();
    await closed;
  }
}

/** Exercise first/last keys through real JWT+TLS without enumerating foreign capabilities. */
export async function verifyRoutingScale(service, fixture) {
  const path = '/api/orders/' + fixture.row + '/calculate',
    body = { amount: 7 },
    before = service.stats();
  for (const token of ['', fixture.invalidToken, fixture.foreignToken])
    assert.equal(
      (await routingRequest(service, fixture, path, { token, method: 'POST', body })).status,
      401,
    );
  assert.equal(
    (
      await routingRequest(service, fixture, path, {
        token: fixture.unscopedToken,
        method: 'POST',
        body,
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await routingRequest(service, fixture, path, {
        token: fixture.emptyToken,
        method: 'POST',
        body,
      })
    ).status,
    404,
  );
  assert.equal(
    (await routingRequest(service, fixture, path, { method: 'POST', body: { amount: 'invalid' } }))
      .status,
    400,
  );
  if (service.size === 1)
    assert.equal(
      (
        await routingRequest(service, fixture, path, {
          token: fixture.otherToken,
          method: 'POST',
          body,
        })
      ).status,
      404,
    );
  for (const [token, visible] of [
    [fixture.token, true],
    [fixture.otherToken, service.size > 1],
    [fixture.emptyToken, false],
    [fixture.unscopedToken, false],
  ]) {
    const result = await routingRequest(service, fixture, capabilitiesPath, { token });
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'private, no-store');
    assert.match(result.headers.vary, /Authorization/i);
    assert.deepEqual(result.body, {
      schemaVersion: '1.0.0',
      revision: service.registry.revision,
      activationGeneration: 7,
      capabilities: visible
        ? [
            {
              operationId: 'orders.calculate',
              method: 'POST',
              path: calculatePath,
              label: 'Calculate an order',
            },
          ]
        : [],
    });
  }
  assert.equal((await routingRequest(service, fixture, capabilitiesPath + '?limit=1')).status, 400);
  await rejectScaleTls(service, fixture, false);
  await rejectScaleTls(service, fixture, true);
  assert.deepEqual(
    service.stats(),
    before,
    'All denied traffic and discovery must precede business effects',
  );
  await routingScaleCycle(service, fixture, 0);
  if (service.size > 1) await routingScaleCycle(service, fixture, 1);
  const foreign = await routingRequest(
    service,
    fixture,
    '/api/orders/' + fixture.otherRow + '/calculate',
    { method: 'POST', body },
  );
  assert.equal(foreign.status, 200);
  assert.deepEqual(foreign.body, { found: false, total: 0 });
  const hinted = await routingRequest(service, fixture, path + '?tenant=' + fixture.otherTenant, {
    method: 'POST',
    body: {
      amount: 3,
      tenantHint: fixture.otherTenant,
      implementationHint: fixture.implementationHint,
    },
  });
  assert.equal(hinted.status, 200);
  assert.deepEqual(hinted.body, { found: true, total: 6 });
  assert.deepEqual(service.stats(), {
    north: 3,
    south: service.size > 1 ? 1 : 0,
    status: 0,
    denied: 0,
    intermediate: 0,
  });
  assert.equal(service.providerLoadCount(), service.nativeMapBuildCount === 1 ? 0 : 1);
  return {
    actualHttpsRequests: 15,
    boundActorsExercised: service.size === 1 ? 1 : 2,
    firstAndLastKeyVerified: true,
    capabilitiesCompleteAndIsolated: true,
    paginationRejected: true,
    unboundIdentityRejected: true,
    forgedHintsIgnored: true,
    tlsDenialsBeforeEffects: 2,
  };
}

/** Parse actual bounded private usage rows; correlate IDs without returning private event bodies. */
export async function routingScaleUsage(service, fixture) {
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
    assertRoutingPrivacy(line, routingScalePrivateValues(fixture));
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
  assert.equal(new Set(children.map((event) => event.tenantId)).size, service.size === 1 ? 1 : 2);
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
