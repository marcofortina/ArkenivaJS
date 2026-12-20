// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { readFile, mkdtemp, rm, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { createRequire } from 'node:module';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { fixtureAdmission, fixtureLimit, guardFixture } from './fixture-admission.mjs';
import mercurius from 'mercurius';
import WebSocket from 'ws';
import { COMPONENTS, createApplication } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { graphqlPlugin, GRAPHQL_CAPABILITY } from '@arkenivajs/graphql';
import { loggingPlugin } from '@arkenivajs/logging';
import { telemetryPlugin } from '@arkenivajs/telemetry';
import { meteringPlugin, createJsonlExporter } from '@arkenivajs/metering';
import { captureSubscriptionUsage } from './graphql-subscription-evidence.mjs';

// Use the already declared GraphQL dependency, rather than adding a second client implementation.
const { createClient } = createRequire(import.meta.resolve('@arkenivajs/graphql'))('graphql-ws');
export const subscriptionOrigin = 'https://owned-subscription.example.test';
export const subscriptionProfiles = Object.freeze([
  'BASELINE',
  'FRAMEWORK',
  'STANDARD',
  'DETAILED',
]);

export async function subscriptionDeadline(pending, milliseconds = 5000) {
  let timer;
  try {
    return await Promise.race([
      pending,
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new Error('The owned subscription deadline expired')),
          milliseconds,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Application-owned, explicitly test-only delivery. This is not a shared production broker. */
export function createSubscriptionSource(authority, maximum = 100, capacity = 4) {
  assert.ok(Number.isSafeInteger(maximum) && maximum >= 1 && maximum <= 100);
  assert.ok(Number.isSafeInteger(capacity) && capacity >= 1 && capacity <= 4);
  const sources = new Set(),
    changes = new EventEmitter();
  let closed = false,
    acquired = 0,
    retired = 0,
    dropped = 0,
    peakQueued = 0;
  const verify = (topic, tenant) => {
    assert.equal(closed, false);
    assert.equal(topic, 'counter');
    assert.equal(authority.tenantFrom(tenant.identity), tenant);
  };
  const port = {
    distribution: 'process',
    securityLevel: 'test-only',
    subscribe(topic, tenant, options = {}) {
      verify(topic, tenant);
      assert.ok(sources.size < maximum, 'The owned source capacity is exhausted');
      const queue = [];
      let wake,
        ended = false,
        failed = false;
      const source = {
        tenant,
        queued: () => queue.length,
        push(value) {
          if (ended) return;
          if (wake) {
            const pending = wake;
            wake = undefined;
            pending.resolve({ done: false, value });
          } else if (queue.length < capacity) {
            queue.push(value);
            peakQueued = Math.max(peakQueued, queue.length);
          } else {
            dropped++;
            stop(true);
          }
        },
        stop: () => stop(),
      };
      const stop = (failure = false) => {
        if (ended) return;
        ended = true;
        failed = failure;
        queue.length = 0;
        options.signal?.removeEventListener('abort', abort);
        sources.delete(source);
        retired++;
        if (wake) {
          const pending = wake;
          wake = undefined;
          if (failed) pending.reject(new Error('The owned source queue overflowed'));
          else pending.resolve({ done: true, value: undefined });
        }
        changes.emit('changed');
      };
      const abort = () => stop();
      sources.add(source);
      acquired++;
      changes.emit('changed');
      options.signal?.addEventListener('abort', abort, { once: true });
      if (options.signal?.aborted) stop();
      return {
        [Symbol.asyncIterator]() {
          return this;
        },
        async next() {
          if (failed) throw new Error('The owned source queue overflowed');
          if (ended) return { done: true, value: undefined };
          if (queue.length) return { done: false, value: queue.shift() };
          assert.equal(wake, undefined, 'Concurrent reads are not supported by the owned source');
          return new Promise((resolve, reject) => {
            wake = { resolve, reject };
          });
        },
        async return() {
          stop();
          return { done: true, value: undefined };
        },
      };
    },
    async publish(topic, value, tenant) {
      verify(topic, tenant);
      assert.ok(Number.isSafeInteger(value) && value >= 0 && value <= 2147483647);
      for (const source of sources)
        if (source.tenant.tenantId === tenant.tenantId) source.push(value);
    },
    async close() {
      if (closed) return;
      closed = true;
      for (const source of [...sources]) source.stop();
    },
  };
  return {
    port,
    stats: () => ({
      active: sources.size,
      queued: [...sources].reduce((sum, source) => sum + source.queued(), 0),
      acquired,
      retired,
      dropped,
      peakQueued,
      perSourceCapacity: capacity,
    }),
    async ready(count) {
      const signal = AbortSignal.timeout(5000);
      while (sources.size !== count) await once(changes, 'changed', { signal });
    },
  };
}

/** The reference shares signed AuthService admission, TLS, schema and explicit field policies. */
export async function createSubscriptionServer(fixture, mode, endpoint, options = {}) {
  assert.ok(subscriptionProfiles.includes(mode));
  const enabled = ['STANDARD', 'DETAILED'].includes(mode),
    baseline = mode === 'BASELINE';
  const workspace = enabled
    ? await mkdtemp(join(tmpdir(), 'arkenivajs-subscription-usage-'))
    : undefined;
  const sink = new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });
  let app, server, source, auth, graphql, origin, gate, enterSlow, closing, exporter;
  const slowEntered = new Promise((resolve) => {
    enterSlow = resolve;
  });
  let releaseSlow;
  const slowGate = new Promise((resolve) => {
    releaseSlow = resolve;
  });
  const sockets = new Set(),
    physicalChanges = new EventEmitter();
  const authorized = (context) => {
    try {
      return (
        !!context.auth &&
        context.identity.scopes.includes('orders:read') &&
        auth.tenantFrom(context.identity) === context.auth
      );
    } catch {
      return false;
    }
  };
  const revalidateReference = async (context) => {
    assert.ok(authorized(context));
    const current = await auth.verifyBearer(context.authorization);
    assert.equal(current.subject, context.identity.subject);
    assert.equal(current.issuer, context.identity.issuer);
    assert.equal(auth.tenantFrom(current).tenantId, context.auth.tenantId);
    assert.ok(current.scopes.includes('orders:read'));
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
          if (baseline) await revalidateReference(context);
          return source.port.subscribe('counter', context.auth, { signal: context.signal });
        },
        async resolve(value, args, context) {
          assert.ok(authorized(context));
          if (baseline) await revalidateReference(context);
          if (args.slow) {
            gate = true;
            enterSlow();
            await slowGate;
          }
          return value;
        },
      },
    },
  };
  const schema =
    'type Query { ping: String! } type Subscription { counterChanged(slow: Boolean = false): Int! }';
  const close = () =>
    (closing ??= (async () => {
      releaseSlow();
      try {
        await source?.port.close();
      } finally {
        const physical = [...sockets].map(
          (socket) => new Promise((resolve) => socket.once('close', resolve)),
        );
        for (const socket of sockets) socket.destroy();
        try {
          await subscriptionDeadline(Promise.all(physical));
          if (baseline) await server?.close();
        } finally {
          try {
            await app?.stop();
          } finally {
            try {
              await exporter?.close();
            } finally {
              sink.destroy();
              if (workspace) await rm(workspace, { recursive: true, force: true });
            }
          }
        }
      }
    })());
  try {
    if (enabled && options.usageRotation) {
      assert.ok(
        Object.keys(options.usageRotation).every((key) =>
          ['maxFileBytes', 'retainedFiles', 'rotationIntervalMs'].includes(key),
        ),
      );
      exporter = await createJsonlExporter({
        workspace,
        path: 'usage.jsonl',
        ...options.usageRotation,
      });
    }
    app = await createApplication({
      service: { name: 'graphql-subscription-comparison', version: '1.0.0', environment: 'test' },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      ...(!baseline
        ? {
            http: {
              host: '127.0.0.1',
              port: 0,
              protocol: 'https',
              tls: {
                privateKeyFile: fixture.privateKeyFile,
                certificateFile: fixture.certificateFile,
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
          allowInsecureLoopback: true,
          authorizeTenant: (_identity, tenant) =>
            [fixture.tenant, fixture.otherTenant].includes(tenant),
        }),
        ...(enabled
          ? [
              telemetryPlugin({
                endpoint,
                allowInsecureLoopback: true,
                exportIntervalMs: 1000,
                exportTimeoutMs: 1000,
              }),
              meteringPlugin({
                workspace,
                dependencies: ['telemetry'],
                ...(exporter ? { exporter } : {}),
              }),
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
                  limits: { maxDocumentBytes: 1024, maxVariablesBytes: 1024, maxResultBytes: 1024 },
                },
                subscriptions: {
                  enabled: true,
                  pubsub: {
                    distribution: 'process',
                    securityLevel: 'test-only',
                    subscribe: (...args) => source.port.subscribe(...args),
                    publish: (...args) => source.port.publish(...args),
                    close: () => source?.port.close(),
                  },
                  maxConnections: 100,
                  maxOperationsPerConnection: 1,
                  maxQueuedEventsPerConnection: 4,
                  revalidateIntervalMs: 10000,
                  allowedOrigins: [subscriptionOrigin],
                },
              }),
            ]
          : []),
      ],
    });
    await app.start();
    auth = app.resolve(COMPONENTS.auth);
    source = createSubscriptionSource(auth);
    if (baseline) {
      server = Fastify({
        logger: false,
        https: {
          key: await readFile(fixture.privateKeyFile),
          cert: await readFile(fixture.certificateFile),
        },
      });
      await server.register(rateLimit, fixtureLimit('subscription'));
      guardFixture(server);
      server.decorateRequest('subscriptionContext', null);
      server.addHook('preValidation', async (request, reply) => {
        if (request.headers.upgrade?.toLowerCase() === 'websocket') return;
        try {
          const identity = await auth.verifyBearer(request.headers.authorization);
          assert.ok(identity.scopes.includes('orders:read'));
          request.subscriptionContext = { identity, auth: auth.tenantFrom(identity) };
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
        context: (request) => request.subscriptionContext,
        subscription: {
          queueHighWaterMark: 4,
          verifyClient: ({ req }) =>
            req.headers.origin === subscriptionOrigin && sockets.size <= 100,
          async onConnect(data) {
            const identity = await auth.verifyBearer(data.payload?.authorization),
              tenant = auth.tenantFrom(identity);
            assert.ok(identity.scopes.includes('orders:read'));
            return { identity, auth: tenant, authorization: data.payload.authorization };
          },
        },
      });
      origin = await server.listen({ host: '127.0.0.1', port: 0 });
    } else {
      server = app.resolve(COMPONENTS.api).native();
      origin = app.resolve(COMPONENTS.api).address();
      graphql = app.resolve(GRAPHQL_CAPABILITY);
    }
    server.server.on('secureConnection', (socket) => {
      sockets.add(socket);
      socket.once('close', () => {
        sockets.delete(socket);
        physicalChanges.emit('changed');
      });
    });
    const tenants = await Promise.all(
      [fixture.token, fixture.otherTenantToken].map(async (token) =>
        auth.tenantFrom(await auth.verifyBearer('Bearer ' + token)),
      ),
    );
    return {
      origin,
      source,
      graphql,
      physicalConnections: () => sockets.size,
      async retired() {
        const signal = AbortSignal.timeout(5000);
        while (sockets.size) await once(physicalChanges, 'changed', { signal });
        // Let the already-triggered native close handlers finish their asynchronous retirement.
        await nextTurn();
      },
      publish: (tenant, value) => source.port.publish('counter', value, tenants[tenant]),
      slowEntered: () => slowEntered,
      releaseSlow: () => {
        releaseSlow();
        gate = false;
      },
      slowBlocked: () => gate === true,
      async flush() {
        if (enabled) await app.telemetry.flush();
      },
      async instrumentation() {
        if (!enabled) return { enabled: false };
        await app.telemetry.flush();
        const quality = app.telemetry.stats();
        assert.equal(quality.exportFailures + quality.droppedSpans + quality.droppedMetrics, 0);
        const meter = app.resolve(COMPONENTS.meter);
        await meter.flush();
        const meterQuality = meter.snapshot();
        assert.deepEqual(meterQuality, { activeSessions: 0, queueDepth: 0, dropped: 0 });
        let usageDirectory;
        if (options.evidenceDirectory) {
          usageDirectory = join(options.evidenceDirectory, 'usage');
          await mkdir(usageDirectory, { mode: 0o700 });
        }
        const usage = await captureSubscriptionUsage(workspace, usageDirectory);
        return {
          enabled: true,
          samplingRatio: mode === 'STANDARD' ? 0.1 : 1,
          quality,
          meterQuality,
          ...usage,
        };
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}

/** Stock graphql-ws owns every protocol frame; native ws retains actual certificate validation. */
export async function createSubscriptionClient(server, fixture, tenant = 0, options = {}) {
  const wires = new Set();
  let connected,
    failed,
    expected,
    received = 0,
    errors = 0;
  const ready = new Promise((resolve, reject) => {
    connected = resolve;
    failed = reject;
  });
  class TrustedSocket extends WebSocket {
    constructor(url, protocols) {
      super(url, protocols, {
        ca: options.untrusted ? undefined : Buffer.from(fixture.ca, 'base64'),
        origin: options.origin ?? subscriptionOrigin,
      });
      wires.add(this);
      this.once('close', () => wires.delete(this));
    }
  }
  const client = createClient({
    url: server.origin.replace('https:', 'wss:') + '/graphql',
    webSocketImpl: TrustedSocket,
    lazy: false,
    retryAttempts: 0,
    connectionAckWaitTimeout: 3000,
    connectionParams: {
      authorization:
        'Bearer ' + (options.token ?? (tenant === 0 ? fixture.token : fixture.otherTenantToken)),
    },
    on: { connected, error: failed, closed: () => failed(new Error('Owned WSS admission failed')) },
    onNonLazyError: failed,
  });
  try {
    await subscriptionDeadline(ready);
  } catch {
    for (const wire of wires) wire.terminate();
    await client.dispose().catch(() => undefined);
    throw new Error('Owned WSS admission failed');
  }
  let dispose, closing;
  return {
    start(slow = false) {
      assert.equal(dispose, undefined);
      dispose = client.subscribe(
        {
          query: 'subscription($slow:Boolean!){ counterChanged(slow:$slow) }',
          variables: { slow },
        },
        {
          next(result) {
            if (result.errors || !Number.isSafeInteger(result.data?.counterChanged)) {
              errors++;
              expected?.reject(new Error('Owned WSS result failed'));
              return;
            }
            received++;
            const pending = expected;
            expected = undefined;
            if (pending) {
              if (pending.sequence === result.data.counterChanged)
                pending.resolve(performance.now() - pending.started);
              else pending.reject(new Error('Owned WSS event ordering failed'));
            } else errors++;
          },
          error() {
            errors++;
            expected?.reject(new Error('Owned WSS source terminated'));
            expected = undefined;
          },
          complete() {},
        },
      );
    },
    expect(sequence) {
      assert.equal(expected, undefined);
      const started = performance.now();
      return subscriptionDeadline(
        new Promise((resolve, reject) => {
          expected = { sequence, started, resolve, reject };
        }),
      );
    },
    stats: () => ({ received, errors, physicalConnections: wires.size }),
    pause: () => {
      for (const wire of wires) wire.pause();
    },
    resume: () => {
      for (const wire of wires) wire.resume();
    },
    close() {
      return (closing ??= (async () => {
        const physical = [...wires].map(
          (wire) => new Promise((resolve) => wire.once('close', resolve)),
        );
        for (const wire of wires) wire.resume();
        dispose?.();
        for (const wire of wires) wire.terminate();
        await subscriptionDeadline(Promise.all(physical));
        await client.dispose();
        assert.equal(wires.size, 0);
      })());
    },
  };
}

/** A held application consumer and paused real peer exercise the finite source queue, not TCP capacity. */
export async function subscriptionSlowConsumerControl(server, fixture) {
  const clients = [];
  try {
    const healthy = await createSubscriptionClient(server, fixture);
    clients.push(healthy);
    const slow = await createSubscriptionClient(server, fixture);
    clients.push(slow);
    healthy.start();
    slow.start(true);
    await server.source.ready(2);
    const firstHealthy = healthy.expect(100001),
      firstSlow = slow.expect(100001);
    await server.publish(0, 100001);
    await subscriptionDeadline(server.slowEntered());
    await firstHealthy;
    assert.equal(server.slowBlocked(), true);
    slow.pause();
    for (let sequence = 100002; sequence <= 100006; sequence++) {
      const delivered = healthy.expect(sequence);
      await server.publish(0, sequence);
      await delivered;
    }
    assert.equal(server.source.stats().peakQueued, 4);
    assert.equal(server.source.stats().dropped, 1);
    server.releaseSlow();
    slow.resume();
    await firstSlow;
    await server.source.ready(1);
    const recovery = healthy.expect(100007);
    await server.publish(0, 100007);
    await recovery;
    assert.equal(healthy.stats().received, 7);
    assert.equal(healthy.stats().errors, 0);
    return {
      model: 'held application event resolver plus paused real WSS peer',
      sourceQueueCapacity: 4,
      observedPeakSourceQueue: 4,
      observedSourceDrops: 1,
      unaffectedHealthyDeliveries: 7,
      tcpSendBufferSaturationProven: false,
    };
  } finally {
    server.releaseSlow();
    for (const client of clients) client.resume();
    await Promise.allSettled(clients.map((client) => client.close()));
    await server.source.ready(0);
    await server.retired();
  }
}
