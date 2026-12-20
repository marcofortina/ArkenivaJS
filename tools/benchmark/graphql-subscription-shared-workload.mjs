// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { natsNetworkProxy } from '../../packages/messaging/dist-test/fixtures/network-proxy.js';
import { fork } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { mkdir, open, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import WebSocket from 'ws';
import {
  createSubscriptionClient,
  subscriptionDeadline,
} from './graphql-subscription-workload.mjs';
import { subscriptionFailure } from './graphql-subscription-evidence.mjs';
import {
  sharedMetadata,
  sharedOrigin,
  sharedLoadPlan,
} from './graphql-subscription-shared-policy.mjs';

function pod() {
  const child = fork(new URL('./graphql-subscription-shared-pod.mjs', import.meta.url), [], {
    execArgv: [],
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  });
  const pending = new Map();
  let sequence = 0,
    stderrBytes = 0,
    exited = false;
  const exit = new Promise((resolve) =>
    child.once('close', (code, signal) => {
      exited = true;
      for (const waiter of pending.values())
        waiter.reject(new Error('Owned shared pod retired before reply'));
      pending.clear();
      resolve({ pid: child.pid, code, signal });
    }),
  );
  child.stderr.on('data', (chunk) => {
    stderrBytes += chunk.length;
    if (stderrBytes > 65536) child.kill('SIGTERM');
  });
  child.on('error', (error) => {
    for (const waiter of pending.values()) waiter.reject(error);
    pending.clear();
  });
  child.on('message', (message) => {
    const waiter = pending.get(message?.id);
    if (!waiter) return;
    pending.delete(message.id);
    if (message.ok) waiter.resolve(message.result);
    else
      waiter.reject(
        Object.assign(new Error('Owned shared operation failed'), {
          code: message.failure?.code,
          causeCodes: message.failure?.causeCodes,
        }),
      );
  });
  return {
    child,
    exit,
    exited: () => exited,
    stderrBytes: () => stderrBytes,
    async command(command, input) {
      assert.ok(!exited && pending.size < 16);
      const id = ++sequence;
      try {
        return await subscriptionDeadline(
          new Promise((resolve, reject) => {
            pending.set(id, { resolve, reject });
            child.send({ id, command, ...(input ? { input } : {}) }, (error) => {
              if (error) {
                pending.delete(id);
                reject(error);
              }
            });
          }),
          15000,
        );
      } finally {
        pending.delete(id);
      }
    },
  };
}

/** Explicit empty CA overrides inherited authority trust; omission would incorrectly trust NODE_EXTRA_CA_CERTS. */
async function refuseUntrustedWss(origin) {
  const wire = new WebSocket(
    origin.replace('https:', 'wss:') + '/graphql',
    'graphql-transport-ws',
    { ca: [], rejectUnauthorized: true, origin: sharedOrigin },
  );
  const retired = new Promise((resolve) => wire.once('close', resolve));
  try {
    await assert.rejects(
      subscriptionDeadline(
        new Promise((resolve, reject) => {
          wire.once('open', resolve);
          wire.once('error', reject);
        }),
      ),
      (error) =>
        [
          'DEPTH_ZERO_SELF_SIGNED_CERT',
          'SELF_SIGNED_CERT_IN_CHAIN',
          'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
        ].includes(error.code),
    );
  } finally {
    if (wire.readyState !== WebSocket.CLOSED) wire.terminate();
    await subscriptionDeadline(retired);
  }
}

/** Finite cross-process observations are retained before any subsequent profile/cleanup failure. */
export async function runSharedSubscriptionScenario(input) {
  const { directory, fixture, metadata } = input,
    plan = sharedLoadPlan(input.connections),
    pods = [],
    clients = [],
    stopped = [],
    receipts = [],
    cleanupErrors = [],
    clientOwners = new WeakMap();
  let raw,
    rawBytes = 0,
    stage = 'publisher',
    failure,
    proxy,
    publicationAttempts = 0,
    uncertainPublicationAttempts = 0,
    idleObservation,
    queue = Promise.resolve();
  const save = (name, value) =>
    writeFile(
      join(directory, name),
      JSON.stringify(sharedMetadata(metadata, value), null, 2) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
  const journal = (value) =>
    (queue = queue.then(async () => {
      assert.ok(receipts.length < plan.expectedDeliveriesPerProfile);
      const line = Buffer.from(JSON.stringify(value) + '\n');
      rawBytes += line.length;
      assert.ok(rawBytes <= plan.maximumRawBytes);
      await raw.writeFile(line);
      await raw.sync();
      receipts.push(value);
    }));
  const start = async (slot, brokerUrl) => {
    const handle = pod();
    pods.push(handle);
    const workspace = join(directory, 'pod-' + slot);
    await mkdir(workspace, { mode: 0o700 });
    const ready = await handle.command('start', {
      fixture,
      mode: input.mode,
      directory: workspace,
      endpoint: input.endpoint,
      brokerUrl,
      connections: plan.connections,
    });
    assert.equal(ready.pid, handle.child.pid);
    assert.equal(ready.environment, 'production');
    assert.equal(ready.mode, input.mode);
    assert.equal(ready.bus.connected, true);
    Object.assign(handle, { slot, origin: ready.origin, workspace });
    await save('pod-' + slot + '-ready.json', {
      status: 'UNVERIFIED',
      pod: { ...ready, origin: undefined },
    });
    return handle;
  };
  const retired = async (handle) => {
    if (handle.exited()) return;
    const observation = await handle.command('close'),
      exit = await subscriptionDeadline(handle.exit, 15000);
    stopped.push({ slot: handle.slot, ...observation, exit, stderrBytes: handle.stderrBytes() });
    await save('pod-' + handle.slot + '-retired.json', {
      status: 'UNVERIFIED',
      timed: !!observation.resource,
      pod: stopped.at(-1),
    });
    assert.equal(exit.code, 0);
    assert.deepEqual(observation.cleanupErrors, []);
    assert.equal(
      observation.source.active +
        observation.bus.subscriptions +
        observation.bus.pendingPublications +
        observation.physicalConnections +
        observation.logViolations +
        observation.bus.queuedMessages +
        observation.bus.activeHandlers +
        observation.bus.retainedBytes +
        observation.bus.dropped +
        observation.bus.observerFailures +
        observation.source.failures,
      0,
    );
    assert.equal(observation.bus.connected, false);
    assert.equal(observation.resource.gcDelivery.observerDisconnected, true);
  };
  const connect = async (handle, actor) => {
    const client = await createSubscriptionClient(handle, fixture, actor, { origin: sharedOrigin });
    clients.push(client);
    clientOwners.set(client, { slot: handle.slot, pid: handle.child.pid, actor });
    client.start();
    return client;
  };
  const ready = async (handle, count) => {
    for (let attempt = 0; attempt < 100; attempt++) {
      const state = await handle.command('snapshot');
      if (state.source.active === count) {
        await handle.command('ready', { count });
        return;
      }
      await delay(10);
    }
    throw new Error('Owned broker sources did not become ready');
  };
  const expand = async (handle, groups, actorOffset = handle.slot % 2) => {
    for (let index = 2; index < plan.connectionsPerPod; index++)
      groups[(index + actorOffset) % 2].push(await connect(handle, (index + actorOffset) % 2));
    await ready(handle, plan.connectionsPerPod);
  };
  const deliver = async (publisher, actor, value, recipients) => {
    const pending = recipients.map(async (client, index) => {
      const elapsedMs = await client.expect(value);
      await journal({
        publisherSlot: publisher.slot,
        publisherPid: publisher.child.pid,
        actorSlot: actor,
        value,
        receiverIndex: index,
        receiverSlot: clientOwners.get(client).slot,
        receiverPid: clientOwners.get(client).pid,
        receiverActor: clientOwners.get(client).actor,
        elapsedMs,
      });
    });
    const completed = Promise.all(pending);
    void completed.catch(() => undefined);
    publicationAttempts++;
    try {
      await publisher.command('publish', { actor, value });
      await completed;
    } catch (error) {
      await Promise.allSettled(pending);
      throw error;
    }
  };
  try {
    raw = await open(join(directory, 'delivery.jsonl'), 'wx', 0o600);
    const previous = Object.fromEntries(
      ['ARKENIVA_NATS_DISPOSABLE', 'ARKENIVA_NATS_URL'].map((key) => [key, process.env[key]]),
    );
    try {
      process.env.ARKENIVA_NATS_DISPOSABLE = '1';
      process.env.ARKENIVA_NATS_URL = fixture.brokerUrl;
      proxy = await natsNetworkProxy();
    } finally {
      for (const [key, value] of Object.entries(previous))
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
    }
    const proxied = new URL(fixture.brokerUrl);
    proxied.hostname = '127.0.0.1';
    proxied.port = String(proxy.port);
    const publisher = await start(0, proxied.href);
    stage = 'uncertain-publication';
    proxy.pauseReplies();
    uncertainPublicationAttempts++;
    const uncertain = await publisher.command('uncertain');
    await save('uncertain-publication.json', { status: 'UNVERIFIED', publication: uncertain });
    proxy.disconnect();
    proxy.resumeReplies();
    proxy.resume();
    // Only a transport-health probe is retried; the uncertain business event is never repeated.
    let healthy = false;
    for (let attempt = 0; attempt < 30; attempt++) {
      try {
        healthy = (await publisher.command('health')).healthy;
        if (healthy) break;
      } catch {
        // Only the separate transport-health probe is retried, never the uncertain publication.
      }
      await delay(100);
    }
    assert.equal(healthy, true);
    stage = 'cross-process';
    const receiver = await start(1, fixture.brokerUrl),
      localA = await connect(publisher, 0),
      localB = await connect(publisher, 1),
      remoteA = await connect(receiver, 0),
      remoteB = await connect(receiver, 1);
    await ready(publisher, 2);
    await ready(receiver, 2);
    await delay(40);
    assert.ok(
      clients.every((client) => client.stats().received === 0 && client.stats().errors === 0),
      'A fresh shared subscription replayed historical data',
    );
    for (const options of [
      { token: fixture.invalidToken },
      { token: fixture.unscopedToken },
      { origin: 'https://unapproved-shared.invalid' },
    ]) {
      let unexpected;
      try {
        await assert.rejects(
          (async () => {
            unexpected = await createSubscriptionClient(publisher, fixture, 0, {
              origin: sharedOrigin,
              ...options,
            });
          })(),
        );
      } finally {
        await unexpected?.close();
      }
    }
    await refuseUntrustedWss(publisher.origin);
    await ready(publisher, 2);
    const local = [[localA], [localB]],
      remote = [[remoteA], [remoteB]];
    await expand(publisher, local);
    await expand(receiver, remote);
    let cohorts = [
      { handle: publisher, groups: local },
      { handle: receiver, groups: remote },
    ];
    for (let slot = 2; slot < plan.applicationPods; slot++) {
      const handle = await start(slot, fixture.brokerUrl),
        groups = [[await connect(handle, 0)], [await connect(handle, 1)]];
      await expand(handle, groups);
      cohorts.push({ handle, groups });
    }
    const audience = (actor) => cohorts.flatMap((cohort) => cohort.groups[actor]);
    const idleStarted = performance.now();
    while (performance.now() - idleStarted < plan.idleMilliseconds)
      await delay(
        Math.max(1, Math.ceil(plan.idleMilliseconds - (performance.now() - idleStarted))),
      );
    const idleElapsedMs = performance.now() - idleStarted;
    assert.ok(idleElapsedMs >= plan.idleMilliseconds);
    const idlePods = [];
    for (const { handle } of cohorts) {
      const current = await handle.command('snapshot');
      assert.equal(current.source.active, plan.connectionsPerPod);
      assert.equal(current.physicalConnections, plan.connectionsPerPod);
      assert.equal(current.bus.subscriptions, plan.connectionsPerPod);
      idlePods.push({
        slot: handle.slot,
        source: current.source,
        physicalConnections: current.physicalConnections,
        brokerSubscriptions: current.bus.subscriptions,
      });
    }
    assert.ok(
      clients.every((client) => client.stats().received === 0 && client.stats().errors === 0),
    );
    idleObservation = {
      elapsedMs: idleElapsedMs,
      minimumMilliseconds: plan.idleMilliseconds,
      physicalConnections: idlePods.reduce((sum, pod) => sum + pod.physicalConnections, 0),
      pods: idlePods,
      received: 0,
      errors: 0,
    };
    assert.equal(idleObservation.physicalConnections, plan.connections);
    assert.equal(audience(0).length, plan.connections / 2);
    assert.equal(audience(1).length, plan.connections / 2);
    await save('idle-observations.json', { status: 'UNVERIFIED', idleObservation });
    await deliver(publisher, 0, 1, audience(0));
    assert.equal(
      audience(1).reduce((sum, client) => sum + client.stats().received, 0),
      0,
    );
    await deliver(publisher, 1, 2, audience(1));
    await deliver(receiver, 0, 3, audience(0));
    stage = 'receiver-restart';
    for (const client of remote.flat()) await client.close();
    await ready(receiver, 0);
    const before = await receiver.command('instrumentation');
    await save('pod-1-instrumentation.json', { status: 'UNVERIFIED', instrumentation: before });
    await retired(receiver);
    cohorts = cohorts.filter((cohort) => cohort.handle !== receiver);
    await deliver(publisher, 0, 4, audience(0));
    const restarted = await start(plan.applicationPods, fixture.brokerUrl),
      newA = await connect(restarted, 0),
      newB = await connect(restarted, 1);
    await ready(restarted, 2);
    const replacement = [[newA], [newB]];
    await expand(restarted, replacement, 1);
    cohorts.push({ handle: restarted, groups: replacement });
    await delay(40);
    assert.equal(
      replacement
        .flat()
        .reduce((sum, client) => sum + client.stats().received + client.stats().errors, 0),
      0,
    );
    await deliver(publisher, 0, 5, audience(0));
    await deliver(restarted, 1, 6, audience(1));
    stage = 'closed-broker';
    await save('closed-broker.json', {
      status: 'UNVERIFIED',
      observation: await publisher.command('closed-broker'),
    });
    stage = 'retirement';
    for (const client of clients) await client.close();
    await ready(publisher, 0);
    await ready(restarted, 0);
    for (const { handle } of cohorts) {
      await ready(handle, 0);
      const instrumentation = await handle.command('instrumentation');
      await save('pod-' + handle.slot + '-instrumentation.json', {
        status: 'UNVERIFIED',
        instrumentation,
      });
      await retired(handle);
    }
    assert.ok(
      clients.every(
        (client) => client.stats().errors === 0 && client.stats().physicalConnections === 0,
      ),
    );
    assert.equal(new Set(pods.map((handle) => handle.child.pid)).size, plan.applicationPods + 1);
    assert.equal(receipts.length, plan.expectedDeliveriesPerProfile);
    assert.equal(
      receipts.filter((row) => row.publisherPid !== row.receiverPid).length,
      plan.expectedCrossProcessDeliveriesPerProfile,
    );
    assert.ok(receipts.every((row) => row.actorSlot === row.receiverActor));
    stage = 'complete';
  } catch (error) {
    failure = subscriptionFailure(stage, error);
  } finally {
    proxy?.resumeReplies();
    proxy?.resume();
    for (const client of clients)
      try {
        await client.close();
      } catch (error) {
        cleanupErrors.push(subscriptionFailure('client-cleanup', error));
      }
    for (const handle of pods)
      if (!handle.exited())
        try {
          await retired(handle);
        } catch (error) {
          cleanupErrors.push(subscriptionFailure('pod-cleanup', error));
          handle.child.kill('SIGTERM');
          try {
            await subscriptionDeadline(handle.exit, 5000);
          } catch {
            handle.child.kill('SIGKILL');
            await subscriptionDeadline(handle.exit, 5000);
          }
        }
    try {
      proxy?.resumeReplies();
      proxy?.resume();
      await proxy?.close();
    } catch (error) {
      cleanupErrors.push(subscriptionFailure('relay-cleanup', error));
    }
    try {
      await queue;
      await raw?.close();
    } catch (error) {
      cleanupErrors.push(subscriptionFailure('raw-cleanup', error));
    }
  }
  const result = sharedMetadata(metadata, {
    status: failure || cleanupErrors.length ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
    verified: !failure && !cleanupErrors.length,
    stage,
    failure: failure ?? null,
    cleanupErrors,
    timed: receipts.length > 0 || idleObservation !== undefined,
    sampleCount: receipts.length,
    raw: { file: 'delivery.jsonl', rows: receipts.length, bytes: rawBytes },
    pods: stopped,
    distinctProcesses: new Set(pods.map((handle) => handle.child.pid)).size,
    allChildrenRetired: pods.every((handle) => handle.exited()),
    clients: clients.map((client) => ({ ...client.stats(), pod: clientOwners.get(client) })),
    publicationAttempts,
    uncertainPublicationAttempts,
    automaticBusinessRetries: 0,
    idleObservation: idleObservation ?? null,
  });
  await save('observations.json', result);
  return result;
}
