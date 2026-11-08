// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { createRoutingCapabilitiesServer } from './routing-capabilities-workload.mjs';
import {
  observeCapabilityHttp,
  capabilityResponse,
  verifyCapabilityControls,
} from './routing-capabilities-sustained-workload.mjs';
import {
  capabilityUsage,
  capabilityCheckpoint,
} from './routing-capabilities-sustained-evidence.mjs';
import {
  routingSustainedOffers,
  assertRoutingNoLoss,
  createRoutingPrivateWriter,
} from './routing-sustained-policy.mjs';
import { observeSessionsParent } from './sessions-workload.mjs';
import { upstreamFailure } from './routing-upstream-evidence.mjs';

export async function runCapabilitiesWorker(input) {
  const { fixture, plan, directory, metadata } = input;
  assert.equal(metadata.nodeVersion, process.version);
  const services = [],
    phases = [],
    cleanupErrors = [];
  let primary,
    overflow,
    observer,
    overflowObserver,
    verification,
    sdk,
    overflowSdk,
    usage,
    overflowUsage,
    failure,
    stage = 'setup';
  const phase = async (name, seconds) => {
    const output = join(directory, name);
    await mkdir(output, { mode: 0o700 });
    const writer = await createRoutingPrivateWriter(join(output, 'latency.jsonl')),
      before = observer.snapshot();
    let result, resource, raw, stop, phaseFailure;
    let responseBytes = 0;
    const current = {
      ...metadata,
      phase: name,
      loadProfile: {
        offeredRps: plan.rate,
        concurrency: plan.concurrency,
        durationSeconds: seconds,
        warmup: name === 'warmup',
        tenant: 'owned-primary-only',
      },
    };
    try {
      writer.append({
        recordType: 'metadata',
        ...current,
        measured: plan.kind === 'measure',
        timed: seconds > 0,
      });
      if (seconds) stop = observeSessionsParent();
      result = await routingSustainedOffers(
        async () => {
          responseBytes += (await capabilityResponse(primary, fixture)).bytes;
        },
        { rate: plan.rate, seconds, concurrency: plan.concurrency },
        {
          append(row) {
            writer.append({ recordType: 'sample', ...row, tenantIndex: 0 });
          },
        },
      );
    } catch (error) {
      phaseFailure = upstreamFailure(name, error);
    } finally {
      try {
        raw = await writer.close();
      } catch (error) {
        phaseFailure ??= upstreamFailure(name + '-raw', error);
      }
      try {
        await observer.retired();
      } catch (error) {
        phaseFailure ??= upstreamFailure(name + '-physical', error);
      }
      if (stop) {
        const finish = stop;
        try {
          resource = {
            ...(await finish.finishAsync()),
            scope:
              'Owned complete-list HTTPS client/server fixed-offer phase including physical socket and raw-write drain',
            limitations:
              'Process-wide resources; issuer/collector excluded; no independent lookup/auth or per-tenant attribution',
          };
        } catch (error) {
          phaseFailure ??= upstreamFailure(name + '-resource', error);
        }
      }
    }
    const observation = await capabilityCheckpoint(
      directory,
      name + '.json',
      current,
      {
        timed: seconds > 0,
        result: result ?? null,
        resource: resource ?? null,
        raw: { file: name + '/latency.jsonl', ...raw },
        http: { before, after: observer.snapshot() },
        responseBytes,
        failure: phaseFailure ?? null,
        sampleCount: result?.completed ?? 0,
      },
      fixture,
    );
    phases.push(observation);
    if (phaseFailure)
      throw Object.assign(new Error('Capabilities phase failed'), { code: phaseFailure.code });
    assertRoutingNoLoss(result);
    assert.equal(observer.snapshot().finished - before.finished, result.completed);
    assert.ok(Object.values(primary.stats()).every((value) => value === 0));
    return observation;
  };
  try {
    for (const label of ['main', 'overflow']) await mkdir(join(directory, label), { mode: 0o700 });
    primary = await createRoutingCapabilitiesServer(fixture, input.mode, plan.visible, {
      workspace: join(directory, 'main'),
      endpoint: input.endpoint,
    });
    services.push(primary);
    observer = observeCapabilityHttp(primary.httpServer);
    overflow = await createRoutingCapabilitiesServer(fixture, input.mode, 1001, {
      workspace: join(directory, 'overflow'),
      endpoint: input.endpoint,
    });
    services.push(overflow);
    overflowObserver = observeCapabilityHttp(overflow.httpServer);
    stage = 'verification';
    verification = await verifyCapabilityControls(
      primary,
      overflow,
      fixture,
      observer,
      overflowObserver,
    );
    await capabilityCheckpoint(directory, 'verification.json', metadata, { verification }, fixture);
    stage = 'warmup';
    await phase('warmup', plan.warmupSeconds);
    stage = 'steady';
    await phase('steady', plan.measuredSeconds);
    stage = 'exports';
    sdk = (await primary.instrumentation?.()) ?? null;
    overflowSdk = (await overflow.instrumentation?.()) ?? null;
    assert.equal(primary.providerLoads(), input.mode === 'BASELINE' ? 0 : 1);
    assert.equal(overflow.providerLoads(), input.mode === 'BASELINE' ? 0 : 1);
    stage = 'complete';
  } catch (error) {
    failure = upstreamFailure(stage, error);
  } finally {
    for (const [index, server] of services.entries())
      try {
        await server.close();
      } catch (error) {
        cleanupErrors.push(upstreamFailure('server-' + index, error));
      }
    for (const [index, observation] of [observer, overflowObserver].entries())
      if (observation)
        try {
          await observation.retired();
          observation.detach();
        } catch (error) {
          cleanupErrors.push(upstreamFailure('physical-' + index, error));
        }
    if (sdk && verification)
      try {
        usage = await capabilityUsage(join(directory, 'main'), fixture, sdk.meter, {
          requests:
            verification.mainAuthenticatedRequests +
            phases.reduce((sum, value) => sum + value.sampleCount, 0),
          responseBytes:
            verification.mainAuthenticatedBytes +
            phases.reduce((sum, value) => sum + value.responseBytes, 0),
        });
        overflowUsage = await capabilityUsage(
          join(directory, 'overflow'),
          fixture,
          overflowSdk.meter,
          {
            requests: verification.overflowAuthenticatedRequests,
            responseBytes: verification.overflowAuthenticatedBytes,
          },
        );
      } catch (error) {
        cleanupErrors.push(upstreamFailure('usage-capture', error));
      }
  }
  return capabilityCheckpoint(
    directory,
    'worker-observations.json',
    metadata,
    {
      accepted: !failure && !cleanupErrors.length,
      stage,
      failure: failure ?? null,
      cleanupErrors,
      timed: phases.some((value) => value.timed),
      sampleCount: phases.at(-1)?.sampleCount ?? 0,
      verification: verification ?? null,
      warmup: phases[0] ?? null,
      steady: phases[1] ?? null,
      http: observer?.snapshot() ?? null,
      overflowHttp: overflowObserver?.snapshot() ?? null,
      sdk: sdk ?? null,
      overflowSdk: overflowSdk ?? null,
      usage: usage ?? null,
      overflowUsage: overflowUsage ?? null,
      providerLoads: primary?.providerLoads() ?? null,
      overflowProviderLoads: overflow?.providerLoads() ?? null,
      listenersClosed: services.every((server) => !server.httpServer.listening),
      businessEffects: primary?.stats() ?? null,
      registry: primary
        ? {
            revision: primary.registry.revision,
            generation: primary.registry.activationGeneration,
            checksum: primary.registry.contentChecksum,
            operations: primary.registry.operations.length,
            implementations: primary.registry.implementations.length,
            tenants: new Set(primary.registry.bindings.map((binding) => binding.tenantId)).size,
            provider:
              input.mode === 'BASELINE'
                ? 'none/native fixture data'
                : 'trusted in-memory startup snapshot',
            defaultResponseLimit: 1000,
            bindings: primary.registry.bindings.length,
            visible: plan.visible,
            bytes: Buffer.byteLength(JSON.stringify(primary.registry)),
          }
        : null,
    },
    fixture,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.once('message', (input) => {
    void runCapabilitiesWorker(input).then(
      (result) =>
        process.send({ ok: result.accepted, sampleCount: result.sampleCount }, () =>
          process.disconnect(),
        ),
      () => {
        process.exitCode = 1;
        process.send({ ok: false }, () => process.disconnect());
      },
    );
  });
