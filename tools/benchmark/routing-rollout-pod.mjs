// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { createApplication, COMPONENTS } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { loggingPlugin } from '@arkenivajs/logging';
import {
  tenantRoutingPlugin,
  tenantRegistryFileProvider,
  TENANT_ROUTING_CAPABILITY,
} from '@arkenivajs/tenant-routing';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  assertRoutingPrivacy,
  routingSustainedPrivateValues,
} from './routing-sustained-fixture.mjs';

const send = (value) => {
  if (process.connected) process.send(value);
};
const code = (error) =>
  typeof error?.code === 'string' && /^(?:EK|ERR)_[A-Z_]{1,64}$/.test(error.code)
    ? error.code
    : 'OTHER';
let app,
  input,
  stopResource,
  resource,
  rawServer,
  closing,
  releaseHold,
  heldEntered = false,
  heldReleased = false;
let providerLoads = 0,
  violations = 0,
  listeningEvents = 0,
  closeEvents = 0,
  activeHandlers = 0;
let revision, activationGeneration, contentChecksum, podSourceSha256;
let logTail = '';
const sockets = new Set(),
  calls = { v1: [0, 0, 0], v2: [0, 0, 0], hold: [0, 0, 0] },
  events = [];
const sink = new Writable({
  write(chunk, _encoding, done) {
    try {
      const privateValues = routingSustainedPrivateValues(input.fixture),
        text = logTail + chunk.toString('utf8');
      assertRoutingPrivacy(text, privateValues);
      logTail = text.slice(-Math.max(...privateValues.map((value) => value.length)));
    } catch {
      violations++;
    }
    done();
  },
});
const gate = new Promise((resolve) => {
  releaseHold = resolve;
});
const snapshot = () => ({
  pid: process.pid,
  nodeVersion: process.version,
  state: app?.state ?? 'CREATED',
  revision,
  activationGeneration,
  contentChecksum,
  providerLoads,
  calls: structuredClone(calls),
  events: structuredClone(events),
  activeHandlers,
  heldEntered,
  heldReleased,
  listeningEvents,
  closeEvents,
  listening: rawServer?.listening ?? false,
  physicalSockets: sockets.size,
  logViolations: violations,
  podSourceSha256,
  resource: resource ?? null,
});

function stop() {
  return (closing ??= (async () => {
    const retired = Promise.all(
      [...sockets].map((socket) => new Promise((resolve) => socket.once('close', resolve))),
    );
    try {
      await app?.stop({ timeoutMs: 10000 });
      await retired;
      assert.equal(sockets.size, 0);
      assert.equal(activeHandlers, 0);
      assert.equal(violations, 0);
    } finally {
      sink.destroy();
      logTail = '';
      if (stopResource) {
        const finish = stopResource;
        stopResource = undefined;
        resource = await finish.finishAsync();
        resource = {
          ...resource,
          scope:
            'Owned pod process from post-import startup through physical application retirement',
          limitations:
            'Process-wide CPU and sampled RSS/heap; not per request, not additive with supervisor lifetime; issuer and CLI parent excluded',
        };
      }
    }
    return snapshot();
  })());
}

async function start(value) {
  assert.equal(input, undefined);
  input = value;
  assert.ok(Number.isSafeInteger(input.slot) && input.slot >= 0 && input.slot <= 4);
  podSourceSha256 = createHash('sha256')
    .update(await readFile(new URL(import.meta.url)))
    .digest('hex');
  stopResource = observeSessionsParent();
  const actors = [input.fixture.tenant, input.fixture.otherTenant, input.fixture.emptyTenant],
    provider = tenantRegistryFileProvider({
      absolutePath: input.registryPath,
      maxBytes: 65536,
      environment: 'test',
    });
  const execute = async (kind, context) => {
    const actor = actors.indexOf(context.auth.tenantId);
    assert.ok(actor >= 0);
    assert.ok(context.auth.identity.scopes.includes('orders:write'));
    calls[kind][actor]++;
    activeHandlers++;
    try {
      if (kind === 'hold') {
        heldEntered = true;
        send({ event: 'held', pid: process.pid });
        const aborted = () => releaseHold();
        context.signal.addEventListener('abort', aborted, { once: true });
        try {
          await gate;
          assert.equal(context.signal.aborted, false);
        } finally {
          context.signal.removeEventListener('abort', aborted);
        }
      }
      const version = kind === 'v2' ? 2 : 1;
      return { version, ownerSlot: actor, total: context.body.amount * (version === 1 ? 2 : 3) };
    } finally {
      activeHandlers--;
    }
  };
  app = await createApplication({
    service: { name: 'routing-rollout-fixture', version: '1.0.0', environment: 'test' },
    http: {
      protocol: 'https',
      host: '127.0.0.1',
      port: 0,
      tls: {
        certificateFile: input.fixture.certificateFile,
        privateKeyFile: input.fixture.privateKeyFile,
        minVersion: 'TLSv1.3',
      },
    },
    security: {
      issuer: input.fixture.issuer,
      audience: input.fixture.audience,
      algorithms: ['RS256'],
    },
    plugins: [
      loggingPlugin({ destination: sink }),
      securityPlugin({
        jwksUrl: input.fixture.issuer + '/keys',
        allowInsecureLoopback: true,
        authorizeTenant: (_identity, tenant) => actors.includes(tenant),
      }),
      apiPlugin({ dependencies: ['security'], bodyLimitBytes: 4096 }),
      tenantRoutingPlugin({
        registry: {
          async loadSnapshot(options) {
            providerLoads++;
            const loaded = await provider.loadSnapshot(options);
            contentChecksum = loaded.contentChecksum;
            return loaded;
          },
        },
        activation: 'startup',
        handlers: Object.fromEntries(
          ['v1', 'v2', 'hold'].map((kind) => [kind, (context) => execute(kind, context)]),
        ),
        authorize: ({ tenant, policy }) =>
          policy.requiredScopes.every((scope) => tenant.identity.scopes.includes(scope)),
        eventExporter: {
          async export(batch) {
            for (const event of batch) {
              assert.ok(events.length < 256);
              assert.equal(event.registryRevision, revision);
              assert.equal(event.registryActivationGeneration, activationGeneration);
              const actorSlot = actors.indexOf(event.tenantId);
              assert.ok(actorSlot >= 0);
              events.push({
                revision: event.registryRevision,
                activationGeneration: event.registryActivationGeneration,
                operationId: event.operationId,
                actorSlot,
                implementation:
                  event.implementationId?.replace('rollout-implementation-', '') ?? null,
                status: event.status,
                complete: event.quality.complete,
              });
            }
          },
        },
      }),
      {
        id: 'rollout-listener-observation',
        version: '1.0.0',
        capabilities: new Set(),
        dependencies: ['api', 'tenant-routing'],
        init(context) {
          rawServer = context.require(COMPONENTS.api).native().server;
          rawServer.once('listening', () => listeningEvents++);
          rawServer.once('close', () => closeEvents++);
          rawServer.on('secureConnection', (socket) => {
            sockets.add(socket);
            socket.once('close', () => sockets.delete(socket));
          });
        },
        close() {},
      },
    ],
  });
  await app.start();
  const authority = app.resolve(COMPONENTS.auth),
    tenant = authority.tenantFrom(await authority.verifyBearer('Bearer ' + input.fixture.token)),
    service = app.resolve(TENANT_ROUTING_CAPABILITY),
    resolution = service.api.resolve('rollout.action', tenant);
  revision = service.api.revision();
  activationGeneration = resolution.activationGeneration;
  assert.equal(providerLoads, 1);
  assert.equal(listeningEvents, 1);
  return { ...snapshot(), origin: app.api.address() };
}

process.on('message', async (message) => {
  assert.ok(message && Number.isSafeInteger(message.id));
  try {
    let result;
    if (message.command === 'start') result = await start(message.input);
    else if (message.command === 'snapshot') {
      await app.resolve(TENANT_ROUTING_CAPABILITY).events.flush();
      result = snapshot();
    } else if (message.command === 'drain') {
      void stop().catch(() => undefined);
      result = snapshot();
    } else if (message.command === 'release') {
      heldReleased = true;
      releaseHold();
      result = snapshot();
    } else if (message.command === 'stop') {
      releaseHold();
      result = await stop();
    } else throw new Error('Unknown owned rollout command');
    send({ id: message.id, ok: true, result });
    if (message.command === 'stop') process.disconnect();
  } catch (error) {
    send({ id: message.id, ok: false, errorCode: code(error) });
  }
});

for (const signal of ['SIGTERM', 'SIGINT'])
  process.once(signal, () => {
    releaseHold();
    void stop().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  });
