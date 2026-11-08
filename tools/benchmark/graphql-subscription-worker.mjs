// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { setInterval, clearInterval } from 'node:timers';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { observeGc } from './gc-observer.mjs';
import { quantile } from './http-analysis.mjs';
import {
  createSubscriptionRawCapture,
  saveSubscriptionCheckpoint,
  subscriptionArtifactMetadata,
  subscriptionFailure,
} from './graphql-subscription-evidence.mjs';
import {
  createSubscriptionServer,
  createSubscriptionClient,
  subscriptionSlowConsumerControl,
} from './graphql-subscription-workload.mjs';

/** Worker resources include its owned server and clients; the issuer/collector parent is excluded. */
function observeWindow() {
  const before = process.memoryUsage(),
    cpu = process.cpuUsage(),
    started = performance.now(),
    elu = performance.eventLoopUtilization();
  const loop = monitorEventLoopDelay({ resolution: 10 }),
    gc = observeGc(started);
  let peakRss = before.rss,
    peakHeap = before.heapUsed,
    stopped = false;
  const sample = () => {
    const value = process.memoryUsage();
    peakRss = Math.max(peakRss, value.rss);
    peakHeap = Math.max(peakHeap, value.heapUsed);
  };
  loop.enable();
  const timer = setInterval(sample, 10);
  return async () => {
    assert.equal(stopped, false);
    stopped = true;
    sample();
    clearInterval(timer);
    loop.disable();
    const ended = performance.now(),
      after = process.memoryUsage(),
      used = process.cpuUsage(cpu),
      utilization = performance.eventLoopUtilization(elu).utilization;
    const observed = await gc.finishAsync(ended);
    return {
      elapsedMs: ended - started,
      cpuDeltaMicros: used,
      memoryBytes: { before, after, peakRss, peakHeap },
      eventLoopUtilization: utilization,
      eventLoopDelayMeanMs: Number.isFinite(loop.mean) ? loop.mean / 1e6 : null,
      gc: { count: observed.count, durationMs: observed.durationMs },
      gcDelivery: observed.gcDelivery,
    };
  };
}

/** One finite rate is measured without claiming it is the maximum sustainable capacity. */
export async function subscriptionDeliveryPhase(
  server,
  clients,
  rounds,
  options = {},
  dependencies = {},
) {
  const now = dependencies.now ?? (() => performance.now()),
    wait = dependencies.wait ?? delay;
  assert.ok(Number.isSafeInteger(rounds) && rounds >= 1 && rounds <= 180);
  assert.ok(clients.length === 100);
  const rows = [],
    start = now();
  // Preserve each publication slot and the full window after early timer wakes.
  const waitUntil = async (deadline) => {
    let remaining = deadline - now();
    while (remaining > 0) {
      await wait(Math.ceil(remaining));
      remaining = deadline - now();
    }
  };
  for (let index = 0; index < rounds; index++) {
    if (options.paced) await waitUntil(start + index * 1000);
    const sequence = (options.sequenceBase ?? 0) + index,
      pending = clients.map((client, connection) => client.expect(sequence * 2 + (connection % 2)));
    let publicationFailed = false;
    try {
      await server.publish(0, sequence * 2);
      await server.publish(1, sequence * 2 + 1);
    } catch {
      publicationFailed = true;
    }
    const outcomes = await Promise.allSettled(pending),
      batch = [];
    for (const [connection, result] of outcomes.entries()) {
      if (result.status !== 'fulfilled') continue;
      const latencyMs = result.value;
      assert.ok(Number.isFinite(latencyMs) && latencyMs >= 0);
      if (options.retain) batch.push({ connection, event: index, latencyMs });
    }
    if (options.onRound) await options.onRound(batch);
    rows.push(...batch);
    assert.equal(publicationFailed, false, 'Owned publication failed');
    assert.ok(
      outcomes.every((result) => result.status === 'fulfilled'),
      'Owned delivery round was incomplete',
    );
    await server.flush();
  }
  if (options.paced) await waitUntil(start + rounds * 1000);
  const elapsedMs = now() - start;
  assert.equal(server.source.stats().dropped, 0);
  assert.ok(clients.every((client) => client.stats().errors === 0));
  return {
    rounds,
    publishCalls: rounds * 2,
    actualDeliveries: rounds * 100,
    elapsedMs,
    observedDeliveriesPerSecond: (rounds * 100000) / elapsedMs,
    rows,
  };
}

export async function runGraphqlSubscriptionWorker(input) {
  assert.ok(['verify', 'smoke', 'sustained'].includes(input.kind));
  assert.equal(input.metadata.mode, input.mode);
  assert.equal(input.metadata.nodeVersion, process.version);
  await saveSubscriptionCheckpoint(input.directory, 'worker-start.json', input.metadata, {
    status: 'UNVERIFIED',
  });
  const clients = [],
    rawRows = [],
    stop = observeWindow();
  let server, resource, raw, failure;
  let stage = 'setup',
    idleZero,
    idleHundred,
    warmup,
    measured,
    slowConsumer,
    source,
    instrumentation;
  const cleanupFailures = [];
  let rejectedAdmissions = 0;
  try {
    raw = await createSubscriptionRawCapture(input.directory, input.mode);
    server = await createSubscriptionServer(input.fixture, input.mode, input.endpoint, {
      evidenceDirectory: input.directory,
    });
    stage = 'admission';
    for (const options of [
      { token: input.fixture.invalidToken },
      { origin: 'https://foreign.invalid' },
      { untrusted: true },
    ]) {
      await assert.rejects(createSubscriptionClient(server, input.fixture, 0, options));
      rejectedAdmissions++;
    }
    assert.equal(server.source.stats().acquired, 0);
    stage = 'idle-zero';
    const zero = observeWindow();
    await delay(input.kind === 'sustained' ? 1000 : 100);
    idleZero = await zero();
    assert.equal(server.source.stats().active, 0);
    stage = 'connect-hundred';
    for (let index = 0; index < 100; index++) {
      const client = await createSubscriptionClient(server, input.fixture, index % 2);
      clients.push(client);
      client.start();
    }
    await server.source.ready(100);
    assert.equal(server.physicalConnections(), 100);
    stage = 'idle-hundred';
    const hundred = observeWindow();
    await delay(input.kind === 'sustained' ? 1000 : 100);
    idleHundred = await hundred();
    assert.ok(clients.every((client) => client.stats().received === 0));
    stage = 'warmup';
    warmup =
      input.kind === 'sustained'
        ? await subscriptionDeliveryPhase(server, clients, 60, { paced: true, sequenceBase: 1000 })
        : null;
    stage = 'delivery';
    measured = await subscriptionDeliveryPhase(
      server,
      clients,
      input.kind === 'sustained' ? 180 : input.kind === 'smoke' ? 20 : 3,
      {
        paced: input.kind === 'sustained',
        retain: true,
        sequenceBase: 2000,
        async onRound(rows) {
          await raw.append(rows);
          rawRows.push(...rows);
        },
      },
    );
    delete measured.rows;
    assert.equal(rawRows.length, measured.actualDeliveries);
    assert.equal(
      clients.reduce((sum, client) => sum + client.stats().received, 0),
      measured.actualDeliveries + (warmup?.actualDeliveries ?? 0),
    );
    stage = 'retire-hundred';
    await Promise.all(clients.map((client) => client.close()));
    await server.source.ready(0);
    await server.retired();
    stage = 'slow-consumer';
    slowConsumer = await subscriptionSlowConsumerControl(server, input.fixture);
    stage = 'instrumentation';
    instrumentation = await server.instrumentation();
    if (instrumentation.enabled) {
      assert.equal(instrumentation.connectionParents, 102);
      assert.equal(instrumentation.sourceChildren, 102);
      assert.equal(
        instrumentation.eventChildren,
        measured.actualDeliveries + (warmup?.actualDeliveries ?? 0) + 8,
      );
    }
    source = server.source.stats();
    assert.equal(source.active, 0);
    assert.equal(source.queued, 0);
    if (server.graphql) {
      assert.equal(server.graphql.stats().activeSubscriptions, 0);
      assert.equal(server.graphql.stats().activeOperations, 0);
    }
    assert.equal(source.acquired, source.retired);
    stage = 'physical-close';
    await server.close();
    assert.equal(server.physicalConnections(), 0);
    assert.ok(clients.every((client) => client.stats().physicalConnections === 0));
  } catch (error) {
    failure = subscriptionFailure(stage, error);
  } finally {
    const closed = await Promise.allSettled(clients.map((client) => client.close()));
    for (const result of closed)
      if (result.status === 'rejected')
        cleanupFailures.push(subscriptionFailure('client-cleanup', result.reason));
    try {
      await server?.close();
    } catch (error) {
      cleanupFailures.push(subscriptionFailure('server-cleanup', error));
    }
    try {
      resource = await stop();
    } catch (error) {
      cleanupFailures.push(subscriptionFailure('resource-finalization', error));
    }
    try {
      await raw?.close();
    } catch (error) {
      cleanupFailures.push(subscriptionFailure('raw-close', error));
    }
  }
  const verified = !failure && cleanupFailures.length === 0,
    samples = rawRows.map((row) => row.latencyMs);
  const percentiles = samples.length
    ? { p50: quantile(samples, 0.5), p95: quantile(samples, 0.95), p99: quantile(samples, 0.99) }
    : null;
  const result = subscriptionArtifactMetadata(input.metadata, {
    status: verified
      ? input.kind === 'sustained'
        ? 'CONTROLLED_MEASUREMENT'
        : 'FUNCTIONAL_PROBE'
      : 'PARTIAL_UNVERIFIED',
    verified,
    kind: input.kind,
    sharedProductionBrokerVerified: false,
    connections: clients.length,
    rejectedAdmissionsBeforeSource: rejectedAdmissions,
    idleZero: idleZero ?? null,
    idleHundred: idleHundred ?? null,
    warmup: warmup ?? null,
    measuredPhase: measured ?? null,
    slowConsumer: slowConsumer ?? null,
    source: source ?? server?.source.stats() ?? null,
    instrumentation: instrumentation ?? null,
    resource: resource ?? null,
    failure: failure ?? null,
    cleanupFailures,
    sampleCount: raw?.snapshot().rows ?? 0,
    percentiles,
    deliveryLatencyMs: percentiles,
    throughput: measured?.observedDeliveriesPerSecond ?? null,
    errorRate: verified ? 0 : null,
    queueDropCount: (source ?? server?.source.stats())?.dropped ?? null,
    raw: raw?.snapshot() ?? null,
    physicalRetirement: {
      serverConnections: server?.physicalConnections() ?? null,
      clientConnections: clients.reduce(
        (sum, client) => sum + client.stats().physicalConnections,
        0,
      ),
      activeSources: server?.source.stats().active ?? null,
    },
  });
  await saveSubscriptionCheckpoint(input.directory, 'worker-result.json', input.metadata, result);
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runGraphqlSubscriptionWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
