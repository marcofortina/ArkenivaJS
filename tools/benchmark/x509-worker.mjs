// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { getFips, X509Certificate } from 'node:crypto';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { waitForBenchmarkDeadline } from './monotonic-deadline.mjs';
import { setInterval, clearInterval, setImmediate } from 'node:timers';
import { COMPONENTS, createApplication } from '@arkenivajs/core';
import { x509Plugin, X509_CAPABILITY } from '@arkenivajs/security-x509';
import { createTelemetry } from '@arkenivajs/telemetry';
import { nativeCertificateOperations } from './x509-native.mjs';
import { quantile } from './http-analysis.mjs';
import { observeGc } from './gc-observer.mjs';
import { certificatePrivacyCorpus } from './x509-privacy.mjs';
import { certificatePlan, certificateOperations } from './x509-selection.mjs';

const options = JSON.parse(process.env.ARKENIVA_X509_BENCH_WORKER ?? '{}');
assert.ok(process.send && ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(options.mode));
let sustainedPlan;
if (options.sustained !== undefined) {
  const input = options.sustained;
  assert.equal(typeof input.measured, 'boolean');
  assert.ok(Number.isSafeInteger(input.rate));
  sustainedPlan = certificatePlan([
    input.measured ? '--sustained-measure' : '--sustained-smoke',
    '--operation',
    input.operation,
    '--rate',
    String(input.rate),
    '--batch',
    '1',
    '--output',
    input.output,
  ]).sustained;
}
const initialization = new Promise((resolve) =>
  process.once('message', (message) => {
    assert.equal(message.type, 'initialize');
    resolve(message.fixture);
  }),
);
process.send({ type: 'ready' });
const fixture = await initialization;
assert.ok(fixture.leafDer instanceof Uint8Array && fixture.rootDer instanceof Uint8Array);
const service = { name: 'x509-benchmark', version: '1.0.0', environment: 'test' };
const enabled = ['STANDARD', 'DETAILED'].includes(options.mode),
  detailed = options.mode === 'DETAILED';
const scenarios = sustainedPlan ? [sustainedPlan.operation] : certificateOperations;
let requestId = 0;
const pendingRequests = new Map();
process.on('message', (message) => {
  if (message.type !== 'trust-result') return;
  const pending = pendingRequests.get(message.id);
  if (!pending) return;
  pendingRequests.delete(message.id);
  if (message.error) pending.reject(new Error('Disposable trust verification failed'));
  else pending.resolve(message.identity);
});
let app,
  telemetry,
  stage = 'setup',
  providerReads = 0;
const cpuBefore = process.cpuUsage(),
  elapsedStart = performance.now(),
  eluBefore = performance.eventLoopUtilization();
let peakRss = process.memoryUsage().rss,
  peakHeap = process.memoryUsage().heapUsed,
  gcClosed = false;
const memory = setInterval(() => {
  const current = process.memoryUsage();
  peakRss = Math.max(peakRss, current.rss);
  peakHeap = Math.max(peakHeap, current.heapUsed);
}, 10);
const loop = monitorEventLoopDelay({ resolution: 10 });
loop.enable();
const gcObserver = observeGc(elapsedStart);
try {
  const sensitive = certificatePrivacyCorpus(fixture),
    certificate = new X509Certificate(fixture.leafDer);
  telemetry = createTelemetry({
    service,
    mode: enabled ? (detailed ? 'detailed' : 'standard') : 'off',
    samplingRatio: detailed ? 1 : 0.1,
    ...(enabled ? { endpoint: options.collector, allowInsecureLoopback: true } : {}),
    exportIntervalMs: 1000,
    exportTimeoutMs: 1000,
    spanQueueCapacity: 2048,
    labelValues: {
      operation: [...scenarios.map((name) => 'x509.' + name), 'x509.provider', 'inspect_chain'],
    },
  });
  const provider = {
    usage: 'test-only',
    async verifyChainAndRevocation(input, operation) {
      const work = () =>
        new Promise((resolve, reject) => {
          providerReads++;
          const id = ++requestId;
          pendingRequests.set(id, { resolve, reject });
          process.send({
            type: 'trust-request',
            id,
            input,
            timeoutMs: operation?.timeoutMs ?? 1000,
          });
        });
      return detailed
        ? telemetry.withSpan('x509.provider', work, { attributes: { operation: 'x509.provider' } })
        : work();
    },
  };
  let operations;
  if (options.mode === 'BASELINE') operations = nativeCertificateOperations(provider, fixture);
  else {
    const observer = {
      id: 'x509-benchmark-telemetry',
      version: '1.0.0',
      capabilities: new Set(['telemetry']),
      init(context) {
        context.provide(COMPONENTS.telemetry, telemetry);
      },
      close() {},
    };
    app = await createApplication({
      service,
      plugins: [
        x509Plugin({
          trustRoots: { demonstration: [fixture.rootDer] },
          trustProvider: provider,
          policy: {
            maxConcurrent: 1,
            timeoutMs: 1000,
            maxInputBytes: 16384,
            maxOutputBytes: 16384,
          },
        }),
        ...(enabled ? [observer] : []),
      ],
    });
    await app.start();
    const x509 = app.resolve(X509_CAPABILITY),
      parsed = x509.parse(fixture.leafDer);
    operations = {
      parse: () => x509.parse(fixture.leafDer),
      daysUntilExpiry: () => x509.daysUntilExpiry(parsed),
      getFingerprints: () => x509.getFingerprints(parsed),
      inspectChain: () =>
        x509.inspectChain([fixture.leafDer], {
          trustRoots: [fixture.rootDer],
          expectedHostname: 'localhost',
          requireRevocationCheck: true,
        }),
    };
  }
  function validate(name, result) {
    const expected = certificate.fingerprint256.replaceAll(':', '').toLowerCase();
    if (name === 'parse')
      assert.equal(
        result instanceof X509Certificate
          ? result.fingerprint256.replaceAll(':', '').toLowerCase()
          : result.fingerprintSha256,
        expected,
      );
    else if (name === 'getFingerprints') {
      assert.equal(result.sha256, expected);
      assert.equal(result.sha512, certificate.fingerprint512.replaceAll(':', '').toLowerCase());
    } else if (name === 'daysUntilExpiry')
      assert.equal(result, Math.floor((certificate.validToDate.getTime() - Date.now()) / 86400000));
    else assert.equal(result.status, 'trusted');
  }
  const records = [];
  for (const name of scenarios) {
    stage = name;
    const work = () =>
      enabled && name !== 'inspectChain'
        ? telemetry.measure('x509.' + name, operations[name], {
            attributes: { operation: 'x509.' + name },
          })
        : operations[name]();
    for (let index = 0; index < 5; index++) validate(name, await work());
    // Complete the first real export during warmup, retaining its process cost.
    let exporterWarmupMs = null;
    if (enabled && records.length === 0) {
      const exportStarted = performance.now();
      await telemetry.flush();
      exporterWarmupMs = performance.now() - exportStarted;
    }
    if (sustainedPlan) {
      const { runPureSustained } = await import('./pure-sustained.mjs');
      const record = await runPureSustained(
        work,
        (result) => validate(name, result),
        sustainedPlan,
        true,
        options.mode,
      );
      records.push({
        ...record,
        scenarioId: 'x509.' + name,
        mode: options.mode,
        inputBytes: fixture.leafDer.length,
        inputBytesPerSecond: record.throughputHelperCallsPerSecond * fixture.leafDer.length,
        preflightOperations: 5,
        exporterWarmupMs,
      });
      continue;
    }
    const latencies = [],
      pending = [];
    let inFlight = 0,
      errors = 0,
      saturationDrops = 0,
      schedulingDrops = 0,
      maximumOfferLagMs = 0;
    const started = performance.now(),
      interval = 20;
    for (let offer = 0; offer < 50; offer++) {
      const target = started + offer * interval;
      if (target > performance.now()) await waitForBenchmarkDeadline(target);
      const lag = Math.max(0, performance.now() - target);
      maximumOfferLagMs = Math.max(maximumOfferLagMs, lag);
      if (lag > interval) {
        schedulingDrops++;
        continue;
      }
      if (inFlight) {
        saturationDrops++;
        continue;
      }
      inFlight++;
      const at = performance.now();
      pending.push(
        Promise.resolve()
          .then(work)
          .then((result) => {
            const elapsed = performance.now() - at;
            validate(name, result);
            latencies.push(elapsed);
          })
          .catch(() => {
            errors++;
          })
          .finally(() => {
            inFlight--;
          }),
      );
    }
    const end = started + 50 * interval;
    if (end > performance.now()) await waitForBenchmarkDeadline(end);
    await Promise.all(pending);
    const windowMs = performance.now() - started;
    const ordered = [...latencies].sort((a, b) => a - b);
    records.push({
      scenarioId: 'x509.' + name,
      mode: options.mode,
      inputBytes: fixture.leafDer.length,
      warmupOperations: 5,
      exporterWarmupMs,
      offeredOperations: 50,
      completedOperations: latencies.length,
      errors,
      saturationDrops,
      schedulingDrops,
      maximumOfferLagMs,
      offeredRatePerSecond: 50,
      concurrency: 1,
      elapsedMs: windowMs,
      achievedOpsPerSecond: latencies.length / (windowMs / 1000),
      inputBytesPerSecond: (latencies.length * fixture.leafDer.length) / (windowMs / 1000),
      runIterationCount: 1,
      confidenceInterval95: null,
      latencyMs: {
        samples: latencies,
        p50: ordered.length ? quantile(ordered, 0.5) : null,
        p95: ordered.length ? quantile(ordered, 0.95) : null,
        p99: ordered.length ? quantile(ordered, 0.99) : null,
        max: ordered.at(-1) ?? null,
      },
    });
  }
  stage = 'flush';
  await telemetry.flush();
  await app?.stop();
  await telemetry.close();
  await new Promise((resolve) => setImmediate(resolve));
  const current = process.memoryUsage();
  peakRss = Math.max(peakRss, current.rss);
  peakHeap = Math.max(peakHeap, current.heapUsed);
  const stats = telemetry.stats(),
    elu = performance.eventLoopUtilization(eluBefore);
  const eventLoopDelayMs = loop.count
    ? { mean: loop.mean / 1e6, max: loop.max / 1e6, p95: loop.percentile(95) / 1e6 }
    : null;
  const report = {
    mode: options.mode,
    records,
    node: process.version,
    openssl: process.versions.openssl,
    fips: getFips(),
    elapsedMs: undefined,
    cpuDeltaMicros: undefined,
    memory: {
      peakRssBytes: peakRss,
      peakHeapBytes: peakHeap,
      finalRssBytes: current.rss,
      finalHeapBytes: current.heapUsed,
      sampleIntervalMs: 10,
    },
    eventLoopDelayMs,
    eventLoopUtilization: elu,
    providerReads,
    telemetry: stats,
  };
  report.cpuDeltaMicros = process.cpuUsage(cpuBefore);
  const elapsedEnd = performance.now();
  report.elapsedMs = elapsedEnd - elapsedStart;
  clearInterval(memory);
  loop.disable();
  gcClosed = true;
  const gc = await gcObserver.finishAsync(elapsedEnd);
  report.gc = { observedCount: gc.count, observedDurationMs: gc.durationMs };
  report.gcDelivery = gc.gcDelivery;
  process.send({ type: 'result', fingerprints: [...sensitive], report });
} catch {
  process.send({ type: 'failed', stage });
  process.exitCode = 1;
} finally {
  clearInterval(memory);
  loop.disable();
  if (!gcClosed) gcObserver.disconnect();
  try {
    await app?.stop();
  } catch {
    process.exitCode = 1;
  }
  try {
    await telemetry?.close();
  } catch {
    process.exitCode = 1;
  }
  for (const request of pendingRequests.values())
    request.reject(new Error('Certificate benchmark closed'));
  pendingRequests.clear();
  if (process.connected) process.disconnect();
}
