// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { request } from 'node:https';
import { Writable } from 'node:stream';
import { isAbsolute } from 'node:path';
import { TextDecoder } from 'node:util';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { fixtureAdmission, fixtureLimit, guardFixture } from './fixture-admission.mjs';
import canonicalize from 'canonicalize';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { routingCorpus, capabilitiesPath } from './routing-workload.mjs';
import {
  assertRoutingPrivacy,
  routingSustainedPrivateValues,
} from './routing-sustained-fixture.mjs';

/** Build finite owned discovery data; 1001 is solely the explicit overflow control. */
export function routingCapabilitiesCorpus(fixture, visible) {
  assert.ok([0, 10, 100, 1000, 1001].includes(visible));
  const application = routingCorpus(fixture),
    template = application.registry.operations[0],
    operations = Array.from({ length: Math.max(1, visible) }, (_value, index) => ({
      ...template,
      id: 'orders.discovery-' + String(index).padStart(4, '0'),
      path: '/api/discovery-' + index + '/orders/:id/calculate',
      label: 'Calculate an approved order ' + index,
    })),
    bindings = operations.slice(0, visible).map((operation) => ({
      tenantId: fixture.tenant,
      operationId: operation.id,
      implementationId: 'private-capabilities-implementation',
      enabled: true,
    }));
  bindings.push({
    tenantId: fixture.otherTenant,
    operationId: operations[0].id,
    implementationId: 'private-capabilities-implementation',
    enabled: true,
  });
  const content = {
      schemaVersion: '1.1.0',
      operations,
      implementations: [
        { id: 'private-capabilities-implementation', kind: 'handler', handlerKey: 'calculate' },
      ],
      bindings,
    },
    registry = {
      ...content,
      revision: 'routing-visible-capabilities-' + visible,
      activationGeneration: 9,
      activatedAt: '2026-01-01T00:00:00.000Z',
      contentChecksum: 'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex'),
    };
  return {
    registry,
    expected: operations.slice(0, visible).map(({ id, method, path, label }) => ({
      operationId: id,
      method,
      path,
      label,
    })),
    stats: application.stats,
    handlers: {
      calculate(context) {
        if (context.auth.tenantId === fixture.tenant) return application.handlers.north(context);
        assert.equal(context.auth.tenantId, fixture.otherTenant);
        return application.handlers.south(context);
      },
    },
  };
}

/** Native discovery filters trusted fixture data using actual signed identity and scopes. */
async function nativeCapabilities(fixture, corpus) {
  const server = Fastify({
      logger: false,
      https: {
        key: await readFile(fixture.privateKeyFile),
        cert: await readFile(fixture.certificateFile),
      },
    }),
    keys = createRemoteJWKSet(new URL('/keys', fixture.issuer)),
    operations = new Map(corpus.registry.operations.map((value) => [value.id, value]));
  await server.register(rateLimit, fixtureLimit('routing'));
  guardFixture(server);
  server.get(capabilitiesPath, async (incoming, reply) => {
    let identity;
    try {
      const bearer = incoming.headers.authorization;
      assert.ok(typeof bearer === 'string' && /^Bearer [^\s]+$/.test(bearer));
      identity = (
        await jwtVerify(bearer.slice(7), keys, {
          issuer: fixture.issuer,
          audience: fixture.audience,
          algorithms: ['RS256'],
          requiredClaims: ['sub', 'exp', 'tenant_id'],
        })
      ).payload;
      assert.ok(
        [fixture.tenant, fixture.otherTenant, fixture.emptyTenant].includes(identity.tenant_id),
      );
    } catch {
      return reply.code(401).send({ error: 'EK_AUTH_REQUIRED' });
    }
    if (Object.keys(incoming.query).length) return reply.code(400).send({ error: 'EK_TCAP_QUERY' });
    const scopes = new Set(typeof identity.scope === 'string' ? identity.scope.split(' ') : []),
      capabilities = [];
    for (const binding of corpus.registry.bindings) {
      if (!binding.enabled || binding.tenantId !== identity.tenant_id) continue;
      const operation = operations.get(binding.operationId);
      if (!operation.policy.requiredScopes.every((scope) => scopes.has(scope))) continue;
      capabilities.push({
        operationId: operation.id,
        method: operation.method,
        path: operation.path,
        label: operation.label,
      });
      if (capabilities.length > 1000)
        return reply.code(503).send({ error: 'EK_TCAP_LIMIT_EXCEEDED' });
    }
    return reply.header('cache-control', 'private, no-store').header('vary', 'Authorization').send({
      schemaVersion: '1.0.0',
      revision: corpus.registry.revision,
      activationGeneration: corpus.registry.activationGeneration,
      capabilities,
    });
  });
  try {
    const address = await server.listen({ host: '127.0.0.1', port: 0 });
    return {
      api: { address: () => address },
      httpServer: server.server,
      providerLoads: () => 0,
      close: () => server.close(),
    };
  } catch (error) {
    await server.close();
    throw error;
  }
}

/** Execute the stock reference or public plugin, without copying the framework resolver. */
export function createCapabilityLogSink(privateValues) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let tail = '',
    violations = 0;
  const check = (text) => {
    const combined = tail + text;
    assertRoutingPrivacy(combined, privateValues);
    tail = combined.slice(-Math.max(...privateValues.map((value) => value.length)));
  };
  const destination = new Writable({
    write(chunk, _encoding, done) {
      try {
        assert.ok(chunk.length <= 65536);
        check(decoder.decode(chunk, { stream: true }));
      } catch {
        violations++;
      }
      done();
    },
  });
  return {
    destination,
    finish() {
      try {
        check(decoder.decode());
      } catch {
        violations++;
      }
      tail = '';
      assert.equal(violations, 0, 'Private input or invalid UTF8 reached discovery logs');
    },
  };
}

export async function createRoutingCapabilitiesServer(fixture, mode, visible, options = {}) {
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const instrumented = ['STANDARD', 'DETAILED'].includes(mode);
  if (instrumented) {
    assert.ok(isAbsolute(options.workspace));
    assert.equal(typeof options.endpoint, 'string');
  }
  const corpus = routingCapabilitiesCorpus(fixture, visible);
  if (mode === 'BASELINE') return { ...(await nativeCapabilities(fixture, corpus)), ...corpus };
  const [
    { createApplication, COMPONENTS },
    { apiPlugin },
    { securityPlugin },
    { loggingPlugin },
    { tenantRoutingPlugin },
  ] = await Promise.all([
    import('@arkenivajs/core'),
    import('@arkenivajs/api'),
    import('@arkenivajs/security'),
    import('@arkenivajs/logging'),
    import('@arkenivajs/tenant-routing'),
  ]);
  const observers = instrumented
    ? await Promise.all([import('@arkenivajs/telemetry'), import('@arkenivajs/metering')])
    : [];
  let app,
    loads = 0;
  const privateValues = routingSustainedPrivateValues(fixture),
    logs = createCapabilityLogSink(privateValues),
    sink = logs.destination;
  try {
    app = await createApplication({
      service: { name: 'routing-capabilities-comparison', version: '1.0.0', environment: 'test' },
      http: {
        host: '127.0.0.1',
        port: 0,
        protocol: 'https',
        tls: { privateKeyFile: fixture.privateKeyFile, certificateFile: fixture.certificateFile },
      },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      ...(instrumented
        ? {
            telemetry: { mode: mode.toLowerCase(), samplingRatio: mode === 'STANDARD' ? 0.1 : 1 },
            metering: { enabled: true, exporter: 'jsonl', path: 'usage.jsonl' },
          }
        : {}),
      plugins: [
        loggingPlugin({ destination: sink }),
        securityPlugin({
          allowInsecureLoopback: true,
          jwksUrl: fixture.issuer + '/keys',
          authorizeTenant: (_identity, tenant) =>
            [fixture.tenant, fixture.otherTenant, fixture.emptyTenant].includes(tenant),
        }),
        ...(instrumented
          ? [
              observers[0].telemetryPlugin({
                endpoint: options.endpoint,
                allowInsecureLoopback: true,
                exportIntervalMs: 60000,
                exportTimeoutMs: 3000,
                labelValues: { route: [capabilitiesPath, 'unmatched'] },
              }),
              observers[1].meteringPlugin({
                workspace: options.workspace,
                dependencies: ['telemetry'],
              }),
            ]
          : []),
        apiPlugin({
          dependencies: ['security', ...(instrumented ? ['telemetry', 'metering'] : [])],
        }),
        fixtureAdmission(COMPONENTS.api, 'routing'),
        tenantRoutingPlugin({
          registry: {
            loadSnapshot: async () => {
              loads++;
              return corpus.registry;
            },
          },
          handlers: corpus.handlers,
          authorize: () => true,
          activation: 'startup',
        }),
      ],
    });
    await app.start();
    return {
      ...corpus,
      api: app.api,
      httpServer: app.resolve(COMPONENTS.api).native().server,
      providerLoads: () => loads,
      async instrumentation() {
        if (!instrumented) return null;
        const meter = app.resolve(COMPONENTS.meter);
        await meter.flush();
        await app.telemetry.flush();
        const sdk = app.telemetry.stats(),
          quality = meter.stats();
        assert.equal(
          sdk.droppedSpans +
            sdk.droppedMetrics +
            sdk.exportFailures +
            sdk.activeSpans +
            sdk.pendingSpans,
          0,
        );
        assert.equal(sdk.spansStarted, sdk.spansEnded);
        assert.ok(sdk.metricSeries > 0);
        assert.deepEqual(meter.snapshot(), { activeSessions: 0, queueDepth: 0, dropped: 0 });
        for (const key of ['dropped', 'failedExports', 'queueDepth']) assert.equal(quality[key], 0);
        return { samplingRatio: mode === 'STANDARD' ? 0.1 : 1, sdk, meter: quality };
      },
      async close() {
        try {
          await app.stop();
          logs.finish();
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

/** Larger capability responses have their own explicit bound; the old small-receipt client is unchanged. */
export function routingCapabilitiesRequest(
  service,
  fixture,
  { token = fixture.token, query = '' } = {},
) {
  assert.ok(['', '?limit=1', '?tenant=' + fixture.otherTenant].includes(query));
  const address = new URL(service.api.address());
  assert.equal(address.protocol, 'https:');
  assert.equal(address.hostname, '127.0.0.1');
  return new Promise((resolve, reject) => {
    const outgoing = request(
      new URL(capabilitiesPath + query, address),
      {
        agent: false,
        ca: Buffer.from(fixture.ca, 'base64'),
        signal: AbortSignal.timeout(5000),
        headers: {
          'x-tenant-id': fixture.otherTenant,
          ...(token ? { authorization: 'Bearer ' + token } : {}),
        },
      },
      (incoming) => {
        const chunks = [];
        let bytes = 0;
        incoming.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 262144)
            incoming.destroy(new Error('The discovery response exceeded its finite bound'));
          else chunks.push(chunk);
        });
        incoming.once('error', reject);
        incoming.once('end', () => {
          try {
            resolve({
              status: incoming.statusCode,
              headers: incoming.headers,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
              bytes,
            });
          } catch (error) {
            reject(error);
          }
        });
      },
    );
    outgoing.once('error', reject);
    outgoing.end();
  });
}
