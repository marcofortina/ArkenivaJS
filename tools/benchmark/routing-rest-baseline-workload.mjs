// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { request } from 'node:https';
import { join } from 'node:path';
import { calculatePath, routingCorpus, routingRequest } from './routing-workload.mjs';
import {
  assertRoutingPrivacy,
  routingSustainedPrivateValues,
} from './routing-sustained-fixture.mjs';

export const restBaselineModes = ['REST_OFF', 'REST_STANDARD', 'REST_DETAILED'];

/** Register one ordinary public API route, with no dispatcher, registry provider or resolver. */
export async function createRestBaseline(fixture, mode, output) {
  assert.ok(restBaselineModes.includes(mode));
  const [
    { createApplication, COMPONENTS, KitError },
    { apiPlugin },
    { securityPlugin },
    { loggingPlugin },
  ] = await Promise.all([
    import('@arkenivajs/core'),
    import('@arkenivajs/api'),
    import('@arkenivajs/security'),
    import('@arkenivajs/logging'),
  ]);
  const corpus = routingCorpus(fixture),
    metered = mode !== 'REST_OFF',
    privateValues = routingSustainedPrivateValues(fixture);
  let tail = '',
    violations = 0,
    app;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      try {
        assert.ok(chunk.length <= 65536);
        const value = tail + chunk.toString('utf8');
        assertRoutingPrivacy(value, privateValues);
        tail = value.slice(-Math.max(...privateValues.map((item) => item.length)));
      } catch {
        violations++;
      }
      done();
    },
  });
  const meterFile = mode.toLowerCase() + '-usage.jsonl';
  try {
    const plugins = [
      loggingPlugin({ destination: sink }),
      securityPlugin({
        allowInsecureLoopback: true,
        jwksUrl: fixture.issuer + '/keys',
        authorizeTenant: (_identity, tenant) =>
          [fixture.tenant, fixture.otherTenant, fixture.emptyTenant].includes(tenant),
      }),
    ];
    if (metered) {
      const [{ meteringPlugin }, { telemetryPlugin }] = await Promise.all([
        import('@arkenivajs/metering'),
        import('@arkenivajs/telemetry'),
      ]);
      plugins.push(
        meteringPlugin({ workspace: output, dependencies: ['telemetry'] }),
        telemetryPlugin({
          endpoint: fixture.collectorEndpoint,
          allowInsecureLoopback: true,
          exportIntervalMs: 60000,
          exportTimeoutMs: 3000,
          labelValues: { route: [calculatePath, 'unmatched'] },
        }),
      );
    }
    plugins.push(
      apiPlugin({ dependencies: ['security', ...(metered ? ['telemetry', 'metering'] : [])] }),
    );
    app = await createApplication({
      service: { name: 'routing-rest-baseline', version: '1.0.0', environment: 'test' },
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
            telemetry: {
              mode: mode === 'REST_STANDARD' ? 'standard' : 'detailed',
              samplingRatio: mode === 'REST_STANDARD' ? 0.1 : 1,
            },
          }
        : {}),
      plugins,
    });
    app.api.post(calculatePath, {
      schema: corpus.registry.operations[0].schemas,
      auth: { required: true, scopes: ['orders:write'] },
      handler(context) {
        // AuthService supplies this verified context; request hints never select a tenant handler.
        assert.ok(context.auth);
        if (context.auth.tenantId === fixture.tenant) return corpus.handlers.north(context);
        if (context.auth.tenantId === fixture.otherTenant) return corpus.handlers.south(context);
        throw new KitError({
          code: 'EK_HTTP_NOT_FOUND',
          message: 'No application handler for the authenticated tenant',
        });
      },
    });
    await app.start();
    const meter = metered ? app.resolve(COMPONENTS.meter) : undefined;
    return {
      api: app.api,
      stats: corpus.stats,
      meter,
      meterFile: metered ? join(output, meterFile) : null,
      async flush() {
        await meter?.flush();
        if (metered) await app.telemetry.flush();
        assert.equal(violations, 0, 'Private input reached the REST log sink');
        const sdk = metered ? app.telemetry.stats() : null;
        if (sdk) {
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(sdk[key], 0);
          assert.ok(sdk.metricSeries > 0);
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

export async function restBaselineCycle(service, fixture, tenantIndex) {
  assert.ok([0, 1].includes(tenantIndex));
  const response = await routingRequest(
    service,
    fixture,
    '/api/orders/' + (tenantIndex ? fixture.otherRow : fixture.row) + '/calculate',
    {
      token: tenantIndex ? fixture.otherToken : fixture.token,
      method: 'POST',
      body: {
        amount: 7,
        tenantHint: fixture.otherTenant,
        implementationHint: fixture.implementationHint,
      },
    },
  );
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { found: true, total: tenantIndex ? 21 : 14 });
}

async function rejectTls(service, fixture, trusted) {
  let socket;
  const outgoing = request(new URL('/api/orders/row/calculate', service.api.address()), {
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

/** Independent denials precede effects; positive callbacks reuse the dispatcher application's corpus. */
export async function verifyRestBaseline(service, fixture) {
  const path = '/api/orders/' + fixture.row + '/calculate',
    body = { amount: 7 };
  const before = service.stats();
  for (const [token, status] of [
    ['', 401],
    [fixture.invalidToken, 401],
    [fixture.foreignToken, 403],
    [fixture.unscopedToken, 403],
    [fixture.emptyToken, 404],
  ]) {
    assert.equal(
      (await routingRequest(service, fixture, path, { token, method: 'POST', body })).status,
      status,
    );
  }
  assert.equal(
    (await routingRequest(service, fixture, path, { method: 'POST', body: { amount: 'invalid' } }))
      .status,
    400,
  );
  for (const absent of ['/api/tenant/capabilities', '/api/order-status', '/api/denied'])
    assert.equal((await routingRequest(service, fixture, absent)).status, 404);
  await rejectTls(service, fixture, false);
  await rejectTls(service, fixture, true);
  assert.deepEqual(
    service.stats(),
    before,
    'Denied REST traffic must execute no application handler',
  );
  await restBaselineCycle(service, fixture, 0);
  await restBaselineCycle(service, fixture, 1);
  const foreignRow = await routingRequest(
    service,
    fixture,
    '/api/orders/' + fixture.otherRow + '/calculate',
    { method: 'POST', body },
  );
  assert.equal(foreignRow.status, 200);
  assert.deepEqual(foreignRow.body, { found: false, total: 0 });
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
  assertRestHandlerDelta(before, service.stats(), [3, 1]);
  return {
    actualHttpsRequests: 13,
    deniedBeforeHandler: 9,
    tlsDenialsBeforeHandler: 2,
    ownedRowIsolation: true,
    forgedHintsIgnored: true,
    dispatcherEndpointsAbsent: true,
  };
}

export function assertRestHandlerDelta(before, after, successes) {
  assert.deepEqual(after, {
    north: before.north + successes[0],
    south: before.south + successes[1],
    status: before.status,
    denied: before.denied,
  });
}

/** Count only actual public HTTP parent usage. No dispatcher child or request-byte counter is invented. */
export async function restBaselineUsage(service, fixture) {
  if (!service.meter)
    return {
      enabled: false,
      file: null,
      httpParents: null,
      dispatcherChildren: null,
      requestBytes: null,
      responseBytes: null,
    };
  await service.meter.flush();
  const { parseMeteringEvent } = await import('@arkenivajs/metering'),
    ids = new Set(),
    digest = createHash('sha256');
  let bytes = 0,
    tail = '',
    rows = 0,
    parents = 0,
    responseBytes = 0;
  const check = (line) => {
    if (!line) return;
    assert.ok(Buffer.byteLength(line) <= 65536);
    assertRoutingPrivacy(line, routingSustainedPrivateValues(fixture));
    assert.doesNotMatch(
      line,
      /tenant\.routing\.operations|implementationId|registryRevision|registryActivationGeneration/,
    );
    const event = parseMeteringEvent(JSON.parse(line));
    assert.equal(ids.has(event.operationId), false);
    ids.add(event.operationId);
    assert.equal(
      event.operation,
      'POST ' + calculatePath,
      'REST usage must contain the fixed HTTP route only',
    );
    assert.equal(event.parentOperationId, undefined);
    assert.equal(event.counters['http.requests']?.value, 1);
    assert.equal(event.counters['http.requests']?.source, 'observed');
    assert.equal(event.counters['http.response.bytes']?.unit, 'bytes');
    assert.equal(event.counters['http.response.bytes']?.source, 'observed');
    parents++;
    rows++;
    assert.ok(rows <= 50000);
    responseBytes += event.counters['http.response.bytes']?.value ?? 0;
  };
  for await (const chunk of createReadStream(service.meterFile, {
    encoding: 'utf8',
    highWaterMark: 65536,
  })) {
    digest.update(chunk);
    bytes += Buffer.byteLength(chunk);
    assert.ok(bytes <= 67108864);
    tail += chunk;
    const lines = tail.split('\n');
    tail = lines.pop();
    for (const line of lines) check(line);
    assert.ok(Buffer.byteLength(tail) <= 65536);
  }
  check(tail);
  assert.ok(parents >= Object.values(service.stats()).reduce((sum, value) => sum + value, 0));
  const quality = service.meter.stats();
  assert.equal(service.meter.snapshot().activeSessions, 0);
  for (const name of ['dropped', 'failedExports', 'queueDepth']) assert.equal(quality[name], 0);
  assert.equal(quality.enqueued, quality.exported);
  assert.equal(rows, quality.exported);
  return {
    enabled: true,
    httpParents: parents,
    dispatcherChildren: 0,
    duplicateChildByteCounters: 0,
    requestBytes: null,
    responseBytes,
    bytes,
    rows,
    sha256: digest.digest('hex'),
    quality,
  };
}
