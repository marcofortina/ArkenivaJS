// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setImmediate } from 'node:timers/promises';
import { observeSessionsParent } from './sessions-workload.mjs';
import {
  createRoutingPrivateWriter,
  routingSustainedOffers,
  assertRoutingNoLoss,
} from './routing-sustained-policy.mjs';
import {
  createRoutingUpstreamServer,
  upstreamCycle,
  upstreamModes,
  verifyRoutingUpstream,
} from './routing-upstream-workload.mjs';
import {
  upstreamArtifactMetadata,
  readUpstreamUsage,
  saveUpstreamEvidence,
  upstreamFailure,
} from './routing-upstream-evidence.mjs';

/** Each phase checkpoints completed raw records and frozen resources before any acceptance gate. */
export async function runRoutingUpstreamWorker(input) {
  assert.ok(upstreamModes.includes(input.mode));
  assert.deepEqual(
    [input.plan.warmupSeconds, input.plan.measuredSeconds],
    input.plan.kind === 'measure' ? [60, 180] : input.plan.kind === 'smoke' ? [1, 2] : [0, 0],
  );
  assert.equal(input.metadata.nodeVersion, process.version);
  let server,
    verification,
    sdk,
    usage,
    warmup,
    steady,
    stage = 'setup',
    failure,
    cleanupFailure,
    cleanup = false;
  const metadata = upstreamArtifactMetadata({
    ...input.metadata,
    mode: input.mode,
    startedAt: new Date().toISOString(),
    runIterationCount: 1,
    loadProfile: {
      kind: 'fixed-offered-rate',
      offeredRps: input.plan.rate,
      concurrency: input.plan.concurrency,
      warmupSeconds: input.plan.warmupSeconds,
      steadySeconds: input.plan.measuredSeconds,
    },
    planKind: input.plan.kind,
    releaseGate: false,
    status: 'UNVERIFIED',
  });
  const save = (name, value) =>
    saveUpstreamEvidence(input.output, name, { ...metadata, ...value }, input.fixture);
  const phase = async (name, seconds) => {
    const file = name + '.jsonl',
      raw = await createRoutingPrivateWriter(join(input.output, file)),
      before = server.target.stats(),
      stop = seconds ? observeSessionsParent() : undefined;
    let result,
      resource = null,
      artifact,
      phaseFailure;
    try {
      raw.append({ recordType: 'metadata', ...metadata, phase: name });
      result = await routingSustainedOffers(
        async (_index, tenantIndex) => upstreamCycle(server, input.fixture, tenantIndex),
        { rate: input.plan.rate, seconds, concurrency: input.plan.concurrency },
        { append: (row) => raw.append({ recordType: 'sample', ...row }) },
      );
    } catch (error) {
      phaseFailure = error;
    } finally {
      try {
        artifact = await raw.close();
      } catch (error) {
        phaseFailure ??= error;
      } finally {
        if (stop) {
          resource = await stop.finishAsync();
          delete resource.postgresServerResources;
          resource.scope =
            'Co-located HTTPS gateway, approved HTTPS upstream, owned clients, scheduler and raw recording; end frozen before GC delivery drain';
        }
      }
    }
    const observation = {
      phase: name,
      result: result ?? null,
      resource,
      rawArtifact: artifact
        ? { file, ...artifact }
        : { file, bytes: null, records: null, sha256: null },
      before,
      after: server.target.stats(),
      sampleCount: result?.completed ?? null,
      failure: phaseFailure ? upstreamFailure(name, phaseFailure) : null,
    };
    if (name === 'warmup') warmup = observation;
    else steady = observation;
    await save(name + '-checkpoint.json', observation);
    if (phaseFailure) throw phaseFailure;
    assertRoutingNoLoss(result);
    assert.equal(observation.after.calls - before.calls, result.completed);
    assert.equal(observation.after.completed - before.completed, result.completed);
    assert.equal(observation.after.responseBytes - before.responseBytes, result.completed * 25);
    assert.deepEqual(
      observation.after.rows.map((count, index) => count - before.rows[index]),
      [Math.ceil(result.completed / 2), Math.floor(result.completed / 2)],
    );
    assert.equal(observation.after.failures, 0);
    assert.equal(observation.after.active, 0);
    return observation;
  };
  try {
    await save('input-checkpoint.json', { sampleCount: 0 });
    server = await createRoutingUpstreamServer(input.fixture, input.mode, input.output);
    stage = 'verification';
    verification = await verifyRoutingUpstream(server, input.fixture, input.mode);
    await save('verification-checkpoint.json', { verification, sampleCount: 0 });
    stage = 'warmup';
    await phase('warmup', input.plan.warmupSeconds);
    stage = 'steady';
    await phase('steady', input.plan.measuredSeconds);
    stage = 'export';
    await setImmediate();
    sdk = await server.flush();
    if (sdk) {
      for (const key of [
        'droppedSpans',
        'droppedMetrics',
        'exportFailures',
        'pendingSpans',
        'activeSpans',
      ])
        assert.equal(sdk.sdk[key], 0);
      assert.equal(sdk.sdk.spansStarted, sdk.sdk.spansEnded);
      for (const key of ['dropped', 'failedExports', 'queueDepth']) assert.equal(sdk.meter[key], 0);
      assert.equal(sdk.activeMeterSessions, 0);
      assert.equal(sdk.meter.exported, sdk.meter.enqueued);
      usage = await readUpstreamUsage(input.output, input.fixture);
      assert.equal(usage.rows, sdk.meter.exported);
      assert.equal(
        usage.successfulChildren,
        3 + (warmup.result.completed + steady.result.completed),
      );
    }
    await save('export-checkpoint.json', {
      sdk,
      usage: usage ?? null,
      sampleCount: steady.result.completed,
    });
    stage = 'complete';
  } catch (error) {
    failure = upstreamFailure(stage, error);
  } finally {
    try {
      await server?.close();
      cleanup = true;
    } catch (error) {
      cleanupFailure = upstreamFailure('cleanup', error);
      failure ??= cleanupFailure;
    }
  }
  const result = upstreamArtifactMetadata({
    ...metadata,
    accepted: !failure && cleanup,
    failure: failure ?? null,
    cleanupFailure: cleanupFailure ?? null,
    cleanupComplete: cleanup,
    verification: verification ?? null,
    warmup: warmup ?? null,
    steady: steady ?? null,
    sdk: sdk ?? null,
    usage: usage ?? null,
    sampleCount: steady?.result?.completed ?? 0,
    registry: {
      provider: 'trusted-in-memory-startup',
      operations: 1,
      bindings: 2,
      tenants: 2,
      jsonBytes: server ? Buffer.byteLength(JSON.stringify(server.registry)) : null,
      revision: 'routing-approved-upstream-v1',
      activationGeneration: 1,
    },
    finalUpstream: server?.target.stats() ?? null,
    unsupported: {
      independentResolutionAuthorizationSpanSummary: null,
      connectionPoolQueuePressure: null,
      perTenantCpu: null,
      memoryPer1000Bindings: null,
    },
  });
  try {
    await save('worker-result.json', result);
  } catch (error) {
    result.accepted = false;
    result.failure ??= upstreamFailure('result-checkpoint', error);
  }
  return result;
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runRoutingUpstreamWorker(input).then(
      (result) => process.send({ ok: true, result }, () => process.disconnect()),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
