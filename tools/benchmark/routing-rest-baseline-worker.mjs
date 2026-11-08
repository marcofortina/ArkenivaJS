// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setImmediate } from 'node:timers/promises';
// Install before any application/helper import, including resolved first-party file paths.
const dispatcherRoot = new URL('../../packages/tenant-routing/', import.meta.url).href;
const blockedMessage = 'The REST baseline attempted to import tenant routing';
let dispatcherAttempts = 0;
registerHooks({
  resolve(specifier, context, nextResolve) {
    const denied = (value) =>
      value === '@arkenivajs/tenant-routing' ||
      value.startsWith('@arkenivajs/tenant-routing/') ||
      value.startsWith(dispatcherRoot) ||
      value.includes('/node_modules/@arkenivajs/tenant-routing/');
    if (denied(specifier)) {
      dispatcherAttempts++;
      throw new Error(blockedMessage);
    }
    const result = nextResolve(specifier, context);
    if (denied(result.url)) {
      dispatcherAttempts++;
      throw new Error(blockedMessage);
    }
    return result;
  },
});
const { observeSessionsParent } = await import('./sessions-workload.mjs');
const { createRoutingPrivateWriter, routingSustainedOffers, assertRoutingNoLoss } =
  await import('./routing-sustained-policy.mjs');
const {
  createRestBaseline,
  verifyRestBaseline,
  restBaselineCycle,
  restBaselineUsage,
  assertRestHandlerDelta,
  restBaselineModes,
} = await import('./routing-rest-baseline-workload.mjs');
const { assertRoutingPrivacy, routingSustainedPrivateValues } =
  await import('./routing-sustained-fixture.mjs');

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

export async function runRestBaselineWorker(input) {
  assert.ok(restBaselineModes.includes(input.mode));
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
    optionality,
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
          await restBaselineCycle(server, input.fixture, tenantIndex);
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
    server = await createRestBaseline(input.fixture, input.mode, input.output);
    stage = 'verification';
    verification = await verifyRestBaseline(server, input.fixture);
    stage = 'warmup';
    warmup = await phase('warmup', input.plan.warmupSeconds);
    assertRoutingNoLoss(warmup);
    assertRestHandlerDelta(
      warmup.sourceCounters.before,
      warmup.sourceCounters.after,
      warmup.sourceCounters.successfulTenantCallbacks,
    );
    stage = 'steady';
    measured = await phase('steady', input.plan.measuredSeconds);
    assertRoutingNoLoss(measured);
    assertRestHandlerDelta(
      measured.sourceCounters.before,
      measured.sourceCounters.after,
      measured.sourceCounters.successfulTenantCallbacks,
    );
    stage = 'export';
    await setImmediate();
    sdk = (await server.flush?.()) ?? null;
    usage = await restBaselineUsage(server, input.fixture);
    if (server.meterFile) usage.file = basename(server.meterFile);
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
      assert.equal(dispatcherAttempts, 0, 'REST process loaded the optional dispatcher');
      const denied = (error) => error instanceof Error && error.message === blockedMessage;
      await assert.rejects(import('@arkenivajs/tenant-routing'), denied);
      await assert.rejects(import('../../packages/tenant-routing/dist/index.js'), denied);
      assert.equal(dispatcherAttempts, 2);
      optionality = {
        workloadImportAttempts: 0,
        activeNegativeControls: 2,
        meaning: 'Import absence only; no zero CPU or memory claim',
      };
      cleanupComplete = true;
    } catch {
      failureStage ??= 'cleanup';
    }
  }
  const result = {
    ...input.metadata,
    mode: input.mode,
    instrumentation: {
      sdkEnabled: input.mode !== 'REST_OFF',
      samplingRatio: input.mode === 'REST_OFF' ? null : input.mode === 'REST_STANDARD' ? 0.1 : 1,
    },
    registry: null,
    observationCoverage: {
      dispatcherImported: false,
      lookupSpans: null,
      requestByteMetering: null,
      memoryMeans: null,
      coLocatedHttpsClientServer: true,
    },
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
    loadProfile: {
      offeredRps: input.plan.rate,
      concurrency: input.plan.concurrency,
      warmupSeconds: input.plan.warmupSeconds,
      steadySeconds: input.plan.measuredSeconds,
      seed: 137,
    },
    runIterationCount: 1,
    optionality: optionality ?? null,
    verification: verification ?? null,
    warmup: warmup ?? null,
    steady: measured ?? null,
    sampleCount: measured?.completed ?? 0,
    sdk: sdk ?? null,
    usage: usage ?? null,
    cleanupComplete,
  };
  assertRoutingPrivacy(result, routingSustainedPrivateValues(input.fixture));
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runRestBaselineWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
