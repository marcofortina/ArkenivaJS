// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { realpath, lstat, writeFile } from 'node:fs/promises';
import { join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pureBatchOffers, qualifyPureBatchOffers } from './pure-sustained-policy.mjs';
import { observeMfaWindow as observeProcessWindow } from './mfa-resources.mjs';
import { quantile } from './http-analysis.mjs';

/** A phase summary preserves actual resource boundaries without retaining memory-sample arrays. */
function summarizeResources(resource) {
  const { memory, ...rest } = resource;
  const summarize = (name) => {
    const values = memory.map((row) => row[name]);
    assert.ok(values.length && values.every((value) => Number.isFinite(value) && value >= 0));
    return {
      mean: values.reduce((sum, value) => sum + value, 0) / values.length,
      max: Math.max(...values),
      samples: values.length,
    };
  };
  return { ...rest, rssBytes: summarize('rss'), heapBytes: summarize('heapUsed') };
}

/** Normalize steady worker CPU by completed calls, keeping both clocks at batch granularity. */
export function summarizeSteadyBatches(load, { user, system }) {
  for (const micros of [user, system]) assert.ok(Number.isSafeInteger(micros) && micros >= 0);
  for (const count of [load.callsCompleted, load.offered])
    assert.ok(Number.isSafeInteger(count) && count > 0);
  const latency = (samples) => ({
    p50: quantile(samples, 0.5),
    p95: quantile(samples, 0.95),
    p99: quantile(samples, 0.99),
    max: Math.max(...samples),
  });
  const samples = load.innerBatchObservations.map((row) => row.innerElapsedMs);
  return {
    sampleCount: samples.length,
    rawLatency: { unit: 'batch-milliseconds', values: samples },
    batchLatencyMs: latency(samples),
    endToEndBatchLatencyMs: latency(load.rawLatencyMs),
    batchErrorRate: load.errors / load.offered,
    cpuSecondsPer1000HelperCalls: (user + system) / (1000 * load.callsCompleted),
  };
}

/** The worker owns a fresh private profile directory; observations contain no returned helper values. */
export async function runPureSustained(
  work,
  validate,
  plan,
  asynchronous,
  mode,
  asynchronousValidation = false,
) {
  assert.equal(typeof asynchronousValidation, 'boolean');
  const directory = plan.output,
    root = await realpath(fileURLToPath(new URL('../../', import.meta.url)));
  assert.equal(await realpath(directory), directory);
  assert.ok(directory !== root && !directory.startsWith(root + sep));
  const info = await lstat(directory);
  assert.ok(info.isDirectory() && !info.isSymbolicLink() && (info.mode & 0o777) === 0o700);
  if (process.getuid) assert.equal(info.uid, process.getuid());
  const phase = async (name, seconds) => {
    const observer = observeProcessWindow();
    let load, resource;
    try {
      load = await pureBatchOffers(work, validate, {
        rate: plan.rate,
        batchSize: plan.batchSize,
        seconds,
        asynchronous,
        asynchronousValidation,
      });
    } finally {
      resource = summarizeResources(await observer.finishAsync());
    }
    const observation = {
      phase: name,
      operation: plan.operation,
      mode,
      load,
      resource,
      validation: 'UNVERIFIED',
      releaseGate: false,
    };
    await writeFile(
      join(directory, name + '-observations.json'),
      JSON.stringify(observation, null, 2) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
    qualifyPureBatchOffers(load, { rate: plan.rate, batchSize: plan.batchSize, seconds });
    return observation;
  };
  const warmup = await phase('warmup', plan.warmupSeconds),
    steady = await phase('steady', plan.steadySeconds);
  return {
    operation: plan.operation,
    sampleUnit: 'operation-batches',
    ...summarizeSteadyBatches(steady.load, steady.resource.cpuDeltaMicros),
    operationsPerBatch: plan.batchSize,
    helperCalls: steady.load.callsCompleted,
    warmupBatchCount: warmup.load.completed,
    warmupHelperCalls: warmup.load.callsCompleted,
    warmupElapsedMs: warmup.load.elapsedMs,
    elapsedMs: steady.load.elapsedMs,
    throughputBatchesPerSecond: steady.load.completed / (steady.load.elapsedMs / 1000),
    throughputHelperCallsPerSecond: steady.load.callsCompleted / (steady.load.elapsedMs / 1000),
    individualOperationTailLatencyObserved: false,
    loadProfile: steady.load,
    resource: steady.resource,
    warmupResource: warmup.resource,
    validationCoverage:
      'Every returned value is checked outside the inner batch timer; results are cleared after each bounded batch',
    resourceCoverage:
      'Separate steady process CPU/memory/GC/event-loop window includes batch scheduling, result retention/validation and asynchronous SDK work; excludes exporter flush, parent/collector and external servers',
    classification: plan.measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: plan.measured,
    releaseGate: false,
  };
}
