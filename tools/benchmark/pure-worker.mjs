// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { setInterval, clearInterval, setImmediate } from 'node:timers';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { captureFile } from '../../scripts/file-capture.mjs';
import { quantile } from './http-analysis.mjs';
import { observeGc } from './gc-observer.mjs';
import { createPureWorkerFailureCheckpoint } from './pure-worker-failure.mjs';

const resourceSources = [
  'pure-worker.mjs',
  'gc-observer.mjs',
  'http-analysis.mjs',
  'pure-worker-failure.mjs',
];
async function resourceProvenance(additional = []) {
  const result = {};
  for (const name of [...resourceSources, ...additional]) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe benchmark resource source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return result;
}

export function runPureWorker(adapter) {
  process.once('message', (input) => {
    const failure = createPureWorkerFailureCheckpoint();
    // Monitoring never intercepts or suppresses the default fatal exception behavior.
    process.on('uncaughtExceptionMonitor', () => failure.persist('uncaught-exception'));
    process.once('exit', (code) => {
      try {
        if (code !== 0) failure.persist('nonzero-exit');
      } finally {
        failure.close();
      }
    });
    void run(input, adapter, failure).then(
      (result) => {
        failure.enter('response-delivery');
        process.send({ ok: true, result }, () => process.disconnect());
      },
      () => {
        failure.persist('rejection');
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
}

async function run({ mode, fixture, measure, endpoint, sustained }, adapter, failure) {
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  assert.equal(typeof measure, 'boolean');
  let sustainedPlan;
  if (sustained !== undefined) {
    assert.equal(measure, true);
    assert.equal(typeof sustained.measured, 'boolean');
    assert.equal(typeof adapter.validateSample, 'function');
    const { pureSustainedPlan } = await import('./pure-sustained-policy.mjs');
    sustainedPlan = pureSustainedPlan(
      [
        sustained.measured ? '--sustained-measure' : '--sustained-smoke',
        '--operation',
        sustained.operation,
        '--rate',
        String(sustained.rate),
        '--batch',
        String(sustained.batchSize),
        '--output',
        sustained.directory,
      ],
      adapter.sustainedOperations,
    );
    failure.selectDirectory(sustainedPlan.output);
  }

  const standardSamplingRatio =
    adapter.standardSamplingRatio === undefined
      ? sustainedPlan
        ? 0.1
        : 1
      : adapter.standardSamplingRatio;
  assert.ok(
    standardSamplingRatio === 0.1 || standardSamplingRatio === 1,
    'Standard sampling must be 0.1 or the existing diagnostic ratio of 1',
  );
  let app, telemetry, service, disposeFramework;
  const sink = new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });
  const loop = monitorEventLoopDelay({ resolution: 10 });
  try {
    failure.enter('service-startup');
    if (mode === 'BASELINE') service = await adapter.native(fixture);
    else {
      const { createApplication } = await import('@arkenivajs/core'),
        { loggingPlugin } = await import('@arkenivajs/logging'),
        {
          plugin,
          key,
          loggingOptions,
          plugins: dependencies = [],
          http,
          databases,
          security,
          metering,
          configure,
          dispose,
          telemetryOptions,
        } = await adapter.framework(fixture, mode);
      disposeFramework = dispose;
      const plugins = [
        loggingPlugin({ destination: sink, ...loggingOptions }),
        ...dependencies,
        ...(plugin ? [plugin] : []),
      ];
      if (mode === 'STANDARD' || mode === 'DETAILED') {
        const { telemetryPlugin } = await import('@arkenivajs/telemetry');
        plugins.push(
          telemetryPlugin({
            ...telemetryOptions,
            endpoint,
            allowInsecureLoopback: true,
            exportIntervalMs: 60000,
            exportTimeoutMs: 1000,
          }),
        );
      }
      app = await createApplication({
        service: { name: adapter.name + '-comparison', version: '1.0.0', environment: 'test' },
        ...(http ? { http } : {}),
        ...(databases ? { databases } : {}),
        ...(security ? { security } : {}),
        ...(metering ? { metering } : {}),
        ...(mode === 'STANDARD' || mode === 'DETAILED'
          ? {
              telemetry: {
                mode: mode.toLowerCase(),
                samplingRatio: mode === 'DETAILED' ? 1 : standardSamplingRatio,
              },
            }
          : {}),
        plugins,
      });
      await configure?.(app);
      await app.start();
      service = app.resolve(key);
      if (mode === 'STANDARD' || mode === 'DETAILED') telemetry = app.telemetry;
    }
    failure.enter('verification');
    const verification = await adapter.verify(service, fixture),
      records = [];
    failure.enter('source-provenance');
    const resourceSourceFilesSha256 = measure
      ? await resourceProvenance(
          sustainedPlan
            ? [
                'pure-sustained.mjs',
                'pure-sustained-policy.mjs',
                'mfa-resources.mjs',
                'csrf-policy.mjs',
                'mfa-privacy.mjs',
              ]
            : [],
        )
      : undefined;
    const before = process.memoryUsage(),
      cpu = process.cpuUsage(),
      started = performance.now(),
      elu = performance.eventLoopUtilization();
    let peakRss = before.rss,
      peakHeap = before.heapUsed;
    const sampleMemory = () => {
      const value = process.memoryUsage();
      peakRss = Math.max(peakRss, value.rss);
      peakHeap = Math.max(peakHeap, value.heapUsed);
    };
    const interval = setInterval(sampleMemory, 10);
    loop.enable();
    const gcOwnership = { observer: measure ? observeGc(started) : undefined };
    let resource = null;
    try {
      failure.enter('measurement');
      if (sustainedPlan) {
        const workload = adapter.workload(service, fixture);
        assert.equal(typeof workload[sustainedPlan.operation], 'function');
        const { runPureSustained } = await import('./pure-sustained.mjs');
        const validate = adapter.validateSample(sustainedPlan.operation, fixture);
        records.push(
          await runPureSustained(
            workload[sustainedPlan.operation],
            validate,
            sustainedPlan,
            adapter.asynchronous === true,
            mode,
            adapter.asynchronousValidation === undefined ? false : adapter.asynchronousValidation,
          ),
        );
      } else if (measure && adapter.sustainedMeasure && fixture.sustainedEcho) {
        const custom = await adapter.sustainedMeasure(service, fixture);
        assert.ok(Array.isArray(custom) && custom.length >= 1 && custom.length <= 16);
        records.push(...custom);
      } else if (measure) {
        const { Bench } = await import('tinybench');
        const iterations = adapter.iterations ?? 10000,
          warmupIterations = adapter.warmupIterations ?? 1000;
        assert.ok(Number.isSafeInteger(iterations) && iterations >= 10 && iterations <= 10000);
        assert.ok(
          Number.isSafeInteger(warmupIterations) &&
            warmupIterations >= 0 &&
            warmupIterations <= 1000,
        );
        for (const [operation, work] of Object.entries(adapter.workload(service, fixture))) {
          let last;
          const bench = new Bench({
            time: 0,
            iterations,
            warmupTime: 0,
            warmupIterations,
            retainSamples: true,
            throws: true,
          });
          bench.add(
            operation,
            adapter.asynchronous
              ? async () => {
                  last = await work();
                }
              : () => {
                  last = work();
                },
            // Explicit mode prevents Tinybench from probing the callback with an extra call.
            { async: adapter.asynchronous === true },
          );
          await bench.run();
          const result = bench.tasks[0].result;
          assert.equal(result.state, 'completed');
          const samples = result.latency.samples;
          assert.ok(samples.length >= iterations);
          if (adapter.retainRawSamples === true)
            assert.ok(
              samples.length <= 10000 &&
                samples.every((sample) => Number.isFinite(sample) && sample >= 0),
              'Raw latency samples must be finite, nonnegative and bounded',
            );
          records.push({
            operation,
            sampleCount: samples.length,
            ...(adapter.retainRawSamples === true
              ? { rawLatency: { unit: 'milliseconds', values: [...samples] } }
              : {}),
            warmupIterations,
            latencyNanoseconds: {
              p50: quantile(samples, 0.5) * 1e6,
              p95: quantile(samples, 0.95) * 1e6,
              p99: quantile(samples, 0.99) * 1e6,
            },
            throughputOpsPerSecond: result.throughput.mean,
            lastResultType: typeof last,
          });
        }
      }
      await new Promise((resolve) => setImmediate(resolve));
      sampleMemory();
    } catch (error) {
      failure.reject();
      throw error;
    } finally {
      failure.enter('resource-finalization');
      clearInterval(interval);
      loop.disable();
      if (gcOwnership.observer) {
        const ended = performance.now(),
          captured = {
            elapsedMs: ended - started,
            cpuDeltaMicros: process.cpuUsage(cpu),
            memoryBytes: { rssBefore: before.rss, peakRss, heapBefore: before.heapUsed, peakHeap },
            eventLoopUtilization: performance.eventLoopUtilization(elu).utilization,
            eventLoopDelayMs: Number.isFinite(loop.mean) ? loop.mean / 1e6 : null,
          },
          pendingGc = gcOwnership.observer;
        gcOwnership.observer = undefined;
        const observed = await pendingGc.finishAsync(ended);
        resource = {
          ...captured,
          gcCount: observed.count,
          gcDurationMs: observed.durationMs,
          gcDelivery: observed.gcDelivery,
        };
      }
    }
    failure.enter('result-completion');
    const completion = await adapter.complete?.(service, { fixture, measure, records });
    failure.enter('telemetry-flush');
    await telemetry?.flush();
    failure.enter('telemetry-quality');
    const quality = telemetry?.stats() ?? null;
    failure.observeTelemetryQuality(quality);
    if (quality)
      for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
        assert.equal(quality[key], 0);
    return {
      mode,
      nodeVersion: process.version,
      // Qualification does not control workload execution or its mandatory checks.
      classification: sustainedPlan?.measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      measured: sustainedPlan?.measured ?? false,
      timed: measure && records.some((record) => record.sampleCount > 0),
      releaseGate: false,
      verification,
      ...(sustainedPlan
        ? {
            sustained: {
              operation: sustainedPlan.operation,
              rate: sustainedPlan.rate,
              batchSize: sustainedPlan.batchSize,
              warmupSeconds: sustainedPlan.warmupSeconds,
              steadySeconds: sustainedPlan.steadySeconds,
              standardSamplingRatio,
            },
          }
        : {}),
      ...(records.some((row) => Object.hasOwn(row, 'accepted'))
        ? { accepted: records.every((row) => row.accepted !== false) }
        : {}),
      ...(completion === undefined ? {} : { completion }),
      records,
      resource,
      ...(resourceSourceFilesSha256 === undefined ? {} : { resourceSourceFilesSha256 }),
      quality,
    };
  } catch (error) {
    failure.reject();
    throw error;
  } finally {
    await closeWorker(app, disposeFramework, mode, adapter, service, sink, failure);
  }
}

async function closeWorker(app, disposeFramework, mode, adapter, service, sink, failure) {
  try {
    failure.enter('application-stop');
    await app?.stop();
    failure.enter('framework-dispose');
    await disposeFramework?.();
    if (mode === 'BASELINE') {
      failure.enter('native-close');
      await adapter.close?.(service);
    }
    failure.enter('sink-close');
    sink.destroy();
  } catch (error) {
    failure.reject();
    throw error;
  }
}
