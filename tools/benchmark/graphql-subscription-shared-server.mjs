// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { createServer } from 'node:net';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { fixtureAdmission, fixtureLimit, guardFixture } from './fixture-admission.mjs';
import mercurius from 'mercurius';
import { createApplication, COMPONENTS } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { graphqlPlugin, GRAPHQL_CAPABILITY } from '@arkenivajs/graphql';
import { createNatsBus } from '@arkenivajs/messaging';
import { loggingPlugin } from '@arkenivajs/logging';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { meteringPlugin } from '@arkenivajs/metering';
import { SharedCounterProvider } from '../../examples/graphql/dist/shared-counter.js';
import { captureSubscriptionUsage, subscriptionFailure } from './graphql-subscription-evidence.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  sharedProfiles,
  sharedLoadPlan,
  sharedOrigin,
  sharedPrivateValues,
  sharedPrivacyScanner,
} from './graphql-subscription-shared-policy.mjs';

/** Select a nonzero owned fixture port; a competing bind makes application startup fail closed. */
export async function selectSharedProductionPort(host) {
  const listener = createServer();
  try {
    await new Promise((resolve, reject) => {
      listener.once('error', reject);
      listener.listen({ host, port: 0, exclusive: true }, resolve);
    });
    const address = listener.address();
    assert.ok(address && typeof address === 'object');
    assert.ok(Number.isSafeInteger(address.port) && address.port > 0 && address.port <= 65535);
    return address.port;
  } finally {
    await new Promise((resolve, reject) => {
      listener.close((error) => {
        if (error && error.code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
        else resolve();
      });
    });
  }
}

/** Compose the reviewed public example adapter and actual managed NATS client without copying either. */
export async function createSharedSubscriptionServer(input) {
  const { fixture, mode, directory, endpoint, brokerUrl } = input;
  assert.ok(sharedProfiles.includes(mode));
  const plan = sharedLoadPlan(input.connections);
  const baseline = mode === 'BASELINE',
    enabled = ['STANDARD', 'DETAILED'].includes(mode),
    source = new SharedCounterProvider(fixture.namespace, plan.sourceCapacityPerPod),
    sockets = new Set(),
    tlsProtocols = {},
    privateValues = [...sharedPrivateValues(fixture), brokerUrl],
    privacy = sharedPrivacyScanner(privateValues);
  const workspace = join(directory, 'meter');
  if (enabled) await mkdir(workspace, { mode: 0o700 });
  let app,
    server,
    bus,
    authority,
    graphql,
    origin,
    closing,
    resource,
    logViolations = 0,
    brokerFailures = 0,
    stopResource = observeSessionsParent();
  const sink = new Writable({
    write(chunk, _encoding, done) {
      try {
        privacy.write(chunk);
      } catch {
        logViolations++;
      }
      done();
    },
  });
  const variable = 'ARKENIVA_GRAPHQL_SHARED_NATS';
  assert.equal(process.env[variable], undefined);
  process.env[variable] = brokerUrl;
  const authorized = (context) => {
    try {
      return (
        !!context.auth &&
        authority.tenantFrom(context.identity) === context.auth &&
        fixture.tenants.includes(context.auth.tenantId) &&
        context.identity.scopes.includes('orders:read')
      );
    } catch {
      return false;
    }
  };
  const verify = async (authorization) => {
    const identity = await authority.verifyBearer(authorization);
    authority.requireScope(identity, 'orders:read');
    return { identity, auth: authority.tenantFrom(identity), authorization };
  };
  const resolvers = {
    Query: {
      ping: (_parent, _args, context) => {
        assert.ok(authorized(context));
        return 'ok';
      },
    },
    Subscription: {
      counterChanged: {
        async subscribe(_parent, _args, context) {
          assert.ok(authorized(context));
          if (baseline) await verify(context.authorization);
          return source.port.subscribe('counter', context.auth, { signal: context.signal });
        },
        async resolve(value, _args, context) {
          assert.ok(authorized(context));
          if (baseline) await verify(context.authorization);
          return value;
        },
      },
    },
  };
  const schema =
    'type Query { ping: String! } type Subscription { counterChanged(slow: Boolean = false, tenantHint: String = "owned-second"): Int! }';
  const snapshot = () => ({
    pid: process.pid,
    nodeVersion: process.version,
    environment: 'production',
    mode,
    source: source.stats(),
    bus: bus?.stats() ?? null,
    graphql: graphql?.stats() ?? null,
    physicalConnections: sockets.size,
    tlsProtocols: { ...tlsProtocols },
    logViolations,
    brokerFailures,
    resource: resource ?? null,
  });
  const close = () =>
    (closing ??= (async () => {
      const errors = [];
      const attempt = async (stage, operation) => {
        try {
          await operation();
        } catch (error) {
          errors.push(subscriptionFailure(stage, error));
        }
      };
      const retired = Promise.all(
        [...sockets].map((socket) => new Promise((resolve) => socket.once('close', resolve))),
      );
      for (const socket of sockets) socket.destroy();
      if (baseline) await attempt('native-server', () => server?.close());
      await attempt('application', () => app?.stop({ timeoutMs: 10000 }));
      await attempt('provider', () => source.port.close());
      await attempt('broker', () => bus?.close({ timeoutMs: 5000 }));
      await attempt('physical-sockets', () => retired);
      try {
        privacy.finish();
      } catch {
        logViolations++;
      }
      sink.destroy();
      delete process.env[variable];
      if (stopResource) {
        const finish = stopResource;
        stopResource = undefined;
        await attempt('resource-observer', async () => {
          resource = {
            ...(await finish.finishAsync()),
            scope:
              'Owned production application pod after module import through WSS/provider/bus retirement',
            limitations:
              'Process-wide observations; parent issuer/collector/relay and broker resources excluded; no per-tenant attribution',
          };
        });
      }
      const result = { ...snapshot(), cleanupErrors: errors };
      if (
        result.source.active ||
        (result.bus?.subscriptions ?? 0) ||
        result.physicalConnections ||
        logViolations
      )
        errors.push({ stage: 'retirement-counters', code: 'ERR_SHARED_CLEANUP', causeCodes: [] });
      return result;
    })());
  try {
    app = await createApplication({
      service: {
        name: 'graphql-production-shared-comparison',
        version: '1.0.0',
        environment: 'production',
      },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      ...(!baseline
        ? {
            http: {
              host: fixture.host,
              port: await selectSharedProductionPort(fixture.host),
              protocol: 'https',
              tls: {
                privateKeyFile: fixture.privateKeyFile,
                certificateFile: fixture.certificateFile,
                minVersion: 'TLSv1.3',
              },
            },
          }
        : {}),
      ...(enabled
        ? {
            telemetry: { mode: mode.toLowerCase(), samplingRatio: mode === 'STANDARD' ? 0.1 : 1 },
            metering: { enabled: true, exporter: 'jsonl', path: 'usage.jsonl' },
          }
        : {}),
      plugins: [
        loggingPlugin({ destination: sink }),
        securityPlugin({
          jwksUrl: fixture.issuer + '/keys',
          authorizeTenant: (_identity, tenant) => fixture.tenants.includes(tenant),
        }),
        ...(enabled
          ? [
              telemetryPlugin({ endpoint, exportIntervalMs: 1000, exportTimeoutMs: 1000 }),
              meteringPlugin({ workspace, dependencies: ['telemetry'] }),
            ]
          : []),
        ...(!baseline
          ? [
              apiPlugin({
                dependencies: ['security', ...(enabled ? ['telemetry', 'metering'] : [])],
              }),
              fixtureAdmission(COMPONENTS.api, 'subscription'),
              graphqlPlugin({
                schema,
                resolvers,
                security: {
                  auth: { required: true, scopes: ['orders:read'] },
                  authorizeField: ({ context }) => authorized(context),
                  limits: {
                    maxDepth: 2,
                    maxDocumentBytes: 1024,
                    maxVariablesBytes: 1024,
                    maxResultBytes: 1024,
                  },
                },
                subscriptions: {
                  enabled: true,
                  pubsub: { ...source.port, distribution: 'shared', securityLevel: 'production' },
                  maxConnections: plan.sourceCapacityPerPod,
                  maxOperationsPerConnection: 1,
                  maxQueuedEventsPerConnection: 4,
                  revalidateIntervalMs: 1000,
                  allowedOrigins: [sharedOrigin],
                },
              }),
            ]
          : []),
      ],
    });
    await app.start();
    authority = app.resolve(COMPONENTS.auth);
    bus = await createNatsBus({
      connectionStringEnv: variable,
      async onError() {
        brokerFailures++;
      },
      ...(enabled ? { telemetry: app.telemetry } : {}),
    });
    source.bind(authority, bus);
    if (baseline) {
      server = Fastify({
        logger: false,
        https: {
          key: await readFile(fixture.privateKeyFile),
          cert: await readFile(fixture.certificateFile),
          minVersion: 'TLSv1.3',
        },
      });
      await server.register(rateLimit, fixtureLimit('subscription'));
      guardFixture(server);
      server.decorateRequest('sharedContext', null);
      server.addHook('preValidation', async (incoming, reply) => {
        if (incoming.headers.upgrade?.toLowerCase() === 'websocket') return;
        try {
          incoming.sharedContext = await verify(incoming.headers.authorization);
        } catch {
          return reply.code(401).send({ errors: [{ message: 'Authentication required' }] });
        }
      });
      await server.register(mercurius, {
        schema,
        resolvers,
        graphiql: false,
        jit: 0,
        queryDepth: 2,
        context: (incoming) => incoming.sharedContext,
        subscription: {
          queueHighWaterMark: 4,
          verifyClient: ({ req }) =>
            req.headers.origin === sharedOrigin && sockets.size <= plan.sourceCapacityPerPod,
          onConnect: (data) => verify(data.payload?.authorization),
        },
      });
      origin = await server.listen({ host: fixture.host, port: 0 });
    } else {
      server = app.resolve(COMPONENTS.api).native();
      origin = app.api.address();
      graphql = app.resolve(GRAPHQL_CAPABILITY);
    }
    server.server.on('secureConnection', (socket) => {
      const protocol = socket.getProtocol();
      assert.equal(protocol, 'TLSv1.3');
      tlsProtocols[protocol] = (tlsProtocols[protocol] ?? 0) + 1;
      sockets.add(socket);
      socket.once('close', () => sockets.delete(socket));
    });
    return {
      origin,
      source,
      snapshot,
      close,
      async ready(count) {
        assert.equal(source.stats().active, count);
        await source.ready();
      },
      async publish(actor, value, options) {
        assert.ok([0, 1].includes(actor));
        const tenant = authority.tenantFrom(
          await authority.verifyBearer(
            'Bearer ' + [fixture.token, fixture.otherTenantToken][actor],
          ),
        );
        authority.requireScope(tenant.identity, 'orders:read');
        return source.port.publish('counter', value, tenant, options);
      },
      health: () => bus.health({ timeoutMs: 200 }),
      async instrumentation() {
        if (!enabled) return { enabled: false };
        await app.telemetry.flush();
        const quality = app.telemetry.stats();
        assert.equal(quality.exportFailures + quality.droppedSpans + quality.droppedMetrics, 0);
        const meter = app.resolve(COMPONENTS.meter);
        await meter.flush();
        const meterQuality = meter.snapshot();
        assert.deepEqual(meterQuality, { activeSessions: 0, queueDepth: 0, dropped: 0 });
        return {
          enabled: true,
          samplingRatio: mode === 'STANDARD' ? 0.1 : 1,
          quality,
          meterQuality,
          ...(await captureSubscriptionUsage(workspace)),
        };
      },
    };
  } catch (error) {
    let retired, cleanupFailure;
    try {
      retired = await close();
    } catch (cleanupError) {
      cleanupFailure = cleanupError;
    }
    if (cleanupFailure)
      throw new AggregateError(
        [error, cleanupFailure],
        'Owned shared application startup and cleanup failed',
        { cause: error },
      );
    throw new AggregateError(
      [
        error,
        ...retired.cleanupErrors.map((failure) =>
          Object.assign(new Error('Owned shared application cleanup failed'), {
            code: failure.code,
          }),
        ),
      ],
      'Owned shared application startup failed',
      { cause: error },
    );
  }
}
