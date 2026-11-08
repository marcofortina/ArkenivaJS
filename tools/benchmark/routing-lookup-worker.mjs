// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Bench } from 'tinybench';
import { createRoutingLookupFixture } from './routing-lookup-fixture.mjs';
import { routingScaleCount } from './routing-scale-policy.mjs';
import { routingScalePrivateValues } from './routing-scale-corpus.mjs';
import { assertRoutingPrivacy } from './routing-sustained-fixture.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  lookupBatchSize,
  lookupSamples,
  lookupWarmupSamples,
  lookupModes,
  lookupBatch,
  lookupDistribution,
} from './routing-lookup-policy.mjs';

export async function runRoutingLookupWorker(input) {
  routingScaleCount(input.bindings);
  const batchSize = input.lookupsPerBatch === undefined ? lookupBatchSize : input.lookupsPerBatch;
  assert.ok([1, lookupBatchSize].includes(batchSize));
  assert.equal(input.nodeVersion, process.version);
  const rows = [];
  let service,
    metadata,
    observations,
    failureStage,
    cleanupComplete = false;
  let stage = 'setup';
  let unmeasuredControlLookups = 0;
  try {
    service = await createRoutingLookupFixture(input.fixture, input.bindings);
    metadata = service.metadata;
    const first = await service.tenant(input.fixture.token),
      last = input.bindings === 1 ? first : await service.tenant(input.fixture.otherToken),
      tenants = [first, last];
    stage = 'verification';
    const expected = tenants.map((tenant) => {
      unmeasuredControlLookups++;
      const value = service.lookups.FRAMEWORK(service.operationId, tenant);
      assert.ok(value);
      unmeasuredControlLookups++;
      assert.deepEqual(service.lookups.BASELINE(service.operationId, tenant), value);
      return value;
    });
    for (const mode of lookupModes)
      for (const operation of ['hit', 'miss']) {
        stage = mode + '-' + operation;
        const batch = lookupBatch(
          service.lookups[mode],
          operation === 'hit' ? service.operationId : 'unregistered.operation',
          tenants,
          operation === 'hit' ? expected : null,
          batchSize,
        );
        const bench = new Bench({
          time: 0,
          iterations: lookupSamples,
          warmupTime: 0,
          warmupIterations: lookupWarmupSamples,
          retainSamples: true,
          throws: true,
        });
        bench.add(operation, batch.work, { async: false });
        const stop = observeSessionsParent();
        let resource, failure;
        try {
          await bench.run();
        } catch (error) {
          failure = error;
        } finally {
          resource = await stop.finishAsync();
          delete resource.postgresServerResources;
        }
        const result = bench.tasks[0].result,
          values = result?.state === 'completed' ? [...result.latency.samples] : [];
        const row = {
          mode,
          operation,
          accepted: false,
          resultState: result?.state ?? 'unavailable',
          rawLatencyAvailable: result?.state === 'completed',
          sampleCount: values.length,
          warmupSamples: lookupWarmupSamples,
          lookupsPerBatch: batchSize,
          counts: { ...batch.counts },
          rawLatencyMsPerBatch: batchSize === 1 ? null : values,
          rawLatencyMsPerLookup: batchSize === 1 ? values : null,
          latency: null,
          taskThroughputBatchesPerSecond:
            result?.state === 'completed' ? result.throughput.mean : null,
          resource: {
            ...resource,
            scope:
              'One child warmup and sampled batch sequence including Tinybench and result checks; excludes application setup, token verification, export and cleanup',
            limitations:
              'Sampled process memory may miss peaks; no individual lookup CPU, heap allocation, per1000-binding memory, or parent/server attribution',
          },
        };
        rows.push(row);
        assert.equal(
          failure,
          undefined,
          'Lookup measurement failed; partial observations retained',
        );
        assert.equal(result.state, 'completed');
        assert.ok(
          Number.isFinite(row.taskThroughputBatchesPerSecond) &&
            row.taskThroughputBatchesPerSecond > 0,
        );
        row.latency = lookupDistribution(values, batch.counts, batchSize);
        row.accepted = true;
      }
    observations = service.observations();
    assert.deepEqual(observations, {
      providerLoads: 1,
      nativeIndexEntries: input.bindings,
      handlerCalls: 0,
      privacyViolations: 0,
    });
    stage = 'complete';
  } catch {
    failureStage = stage;
  } finally {
    try {
      await service?.close();
      cleanupComplete = true;
    } catch {
      failureStage ??= 'cleanup';
    }
  }
  const result = {
    workerPid: process.pid,
    nodeVersion: process.version,
    bindings: input.bindings,
    metadata: metadata ?? null,
    modeOrder: lookupModes,
    classification: 'BOUNDED_MICROBENCHMARK',
    measured: rows.some((row) => row.sampleCount > 0),
    timed: rows.some((row) => row.resource.elapsedMs >= 0),
    releaseGate: false,
    accepted: failureStage === undefined && cleanupComplete,
    failureStage: failureStage ?? null,
    rows,
    observations: observations ?? null,
    unmeasuredControlLookups,
    cleanupComplete,
  };
  assertRoutingPrivacy(result, routingScalePrivateValues(input.fixture));
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runRoutingLookupWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
