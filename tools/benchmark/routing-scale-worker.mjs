// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setImmediate } from 'node:timers/promises';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  createRoutingPrivateWriter,
  routingSustainedOffers,
  assertRoutingNoLoss,
  routingSustainedModes,
} from './routing-sustained-policy.mjs';
import {
  createRoutingScaleServer,
  verifyRoutingScale,
  routingScaleCycle,
  routingScaleUsage,
} from './routing-scale-workload.mjs';
import { assertScaleHandlerDelta, routingScalePrivateValues } from './routing-scale-corpus.mjs';
import { routingScaleCount } from './routing-scale-policy.mjs';
import { assertRoutingPrivacy } from './routing-sustained-fixture.mjs';

async function finishWindow(stop) {
  const observed = await stop.finishAsync();
  delete observed.postgresServerResources;
  return {
    ...observed,
    scope:
      'One child traffic window including its co-located verified HTTPS client/server, scheduler and raw recording/drain; CPU/memory/window end frozen before GC delivery drain',
    limitations:
      'Sampled process RSS/heap can miss short peaks. Parent issuer/collector, supervisor Python and external processes are excluded. No per-parser/lookup CPU attribution or additive nested span duration claim.',
  };
}

export async function runRoutingScaleWorker(input) {
  assert.ok(routingSustainedModes.includes(input.mode));
  routingScaleCount(input.plan.bindings);
  assert.equal(input.plan.scenario, 'local-dispatch');
  assert.equal(input.metadata.nodeVersion, process.version);
  const expectedWindows =
    input.plan.kind === 'measure' ? [60, 180] : input.plan.kind === 'smoke' ? [1, 2] : [0, 0];
  assert.deepEqual([input.plan.warmupSeconds, input.plan.measuredSeconds], expectedWindows);
  let server,
    verification,
    warmup,
    measured,
    usage,
    sdk,
    registry,
    stage = 'setup',
    failureStage,
    failureCode,
    cleanupComplete = false;
  const phase = async (name, seconds) => {
    const file = input.mode.toLowerCase() + '-' + name + '.jsonl',
      raw = await createRoutingPrivateWriter(join(input.output, file)),
      successes = [0, 0],
      before = server.stats(),
      metadata = {
        ...input.metadata,
        mode: input.mode,
        startedAt: new Date().toISOString(),
        loadProfile: {
          kind: 'fixed-offered-rate',
          offeredRps: input.plan.rate,
          concurrency: input.plan.concurrency,
          durationSeconds: seconds,
          warmup: name === 'warmup',
          seed: 137,
        },
        runIterationCount: 1,
        status: 'UNVERIFIED',
        phase: name,
      };
    let result, resource, artifact, stop;
    try {
      raw.append({ recordType: 'metadata', ...metadata });
      if (seconds) stop = observeSessionsParent();
      result = await routingSustainedOffers(
        async (_index, tenantIndex) => {
          await routingScaleCycle(server, input.fixture, tenantIndex);
          successes[tenantIndex]++;
        },
        { rate: input.plan.rate, seconds, concurrency: input.plan.concurrency },
        {
          append(row) {
            raw.append({ recordType: 'sample', ...row });
          },
        },
      );
      raw.append({
        recordType: 'summary',
        sampleCount: result.completed,
        runIterationCount: 1,
        ...result,
      });
    } finally {
      try {
        artifact = await raw.close();
      } finally {
        if (stop) resource = await finishWindow(stop);
      }
    }
    return {
      ...result,
      classification: input.plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      measured: input.plan.kind === 'measure',
      timed: Boolean(result.completed || resource?.elapsedMs > 0),
      resource: resource ?? null,
      sampleCount: result.completed,
      sourceCounters: { before, after: server.stats(), successfulTenantCallbacks: successes },
      rawArtifact: { file, ...artifact },
      metadata,
    };
  };
  try {
    server = await createRoutingScaleServer(
      input.fixture,
      input.mode,
      input.output,
      input.plan.bindings,
    );
    registry = {
      provider:
        input.mode === 'BASELINE'
          ? 'owned-stock-map-reference'
          : 'trusted-in-memory-startup-snapshot',
      providerLoadCountAtStartup: server.providerLoadCount(),
      nativeMapBuildCount: server.nativeMapBuildCount,
      jsonBytes: Buffer.byteLength(JSON.stringify(server.registry)),
      operationCount: server.registry.operations.length,
      implementationCount: server.registry.implementations.length,
      bindingCount: server.registry.bindings.length,
      tenantCount: new Set(server.registry.bindings.map((binding) => binding.tenantId)).size,
      revision: server.registry.revision,
      activationGeneration: server.registry.activationGeneration,
    };
    stage = 'verification';
    verification = await verifyRoutingScale(server, input.fixture);
    stage = 'warmup';
    warmup = await phase('warmup', input.plan.warmupSeconds);
    assertRoutingNoLoss(warmup);
    assertScaleHandlerDelta(
      warmup.sourceCounters.before,
      warmup.sourceCounters.after,
      input.plan.bindings,
      warmup.sourceCounters.successfulTenantCallbacks,
    );
    stage = 'steady';
    measured = await phase('steady', input.plan.measuredSeconds);
    assertRoutingNoLoss(measured);
    assertScaleHandlerDelta(
      measured.sourceCounters.before,
      measured.sourceCounters.after,
      input.plan.bindings,
      measured.sourceCounters.successfulTenantCallbacks,
    );
    stage = 'export';
    await setImmediate();
    sdk = (await server.flush?.()) ?? null;
    usage = await routingScaleUsage(server, input.fixture);
    if (server.meterFile) usage.file = basename(server.meterFile);
    registry.providerLoadCountAfterTraffic = server.providerLoadCount();
    assert.equal(registry.providerLoadCountAfterTraffic, input.mode === 'BASELINE' ? 0 : 1);
    stage = 'complete';
  } catch (error) {
    failureStage = stage;
    failureCode =
      typeof error?.code === 'string' && /^(?:EK|ERR)_[A-Z_]{1,64}$/.test(error.code)
        ? error.code
        : 'UNCLASSIFIED';
  } finally {
    try {
      await server?.close();
      cleanupComplete = true;
    } catch {
      failureStage ??= 'cleanup';
    }
  }
  const result = {
    ...input.metadata,
    mode: input.mode,
    startedAt: input.startedAt,
    accepted: failureStage === undefined && cleanupComplete,
    status: 'UNVERIFIED',
    failureStage: failureStage ?? null,
    failureCode: failureCode ?? null,
    classification: input.plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: input.plan.kind === 'measure',
    timed: Boolean(warmup?.timed || measured?.timed),
    releaseGate: false,
    scenario: input.plan.scenario,
    registryBindings: input.plan.bindings,
    instrumentation: {
      sdkEnabled: ['STANDARD', 'DETAILED'].includes(input.mode),
      samplingRatio: input.mode === 'STANDARD' ? 0.1 : input.mode === 'DETAILED' ? 1 : null,
    },
    loadProfile: {
      offeredRps: input.plan.rate,
      concurrency: input.plan.concurrency,
      warmupSeconds: input.plan.warmupSeconds,
      steadySeconds: input.plan.measuredSeconds,
      seed: 137,
    },
    runIterationCount: 1,
    registry: registry ?? null,
    verification: verification ?? null,
    warmup: warmup ?? null,
    steady: measured ?? null,
    sampleCount: measured?.completed ?? 0,
    sdk: sdk ?? null,
    usage: usage ?? null,
    cleanupComplete,
  };
  assertRoutingPrivacy(result, routingScalePrivateValues(input.fixture));
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runRoutingScaleWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
