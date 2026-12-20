// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { quantile } from './http-analysis.mjs';

export const graphqlSustainedModes = Object.freeze([
  'BASELINE',
  'FRAMEWORK',
  'STANDARD',
  'DETAILED',
]);
export const graphqlSustainedScenarios = Object.freeze([
  'simple-query',
  'nested-loader',
  'mutation',
  'depth-denial',
]);

/** Fixed capture policy preserves complete stock usage rotations for the sustained corpus. */
export const graphqlSustainedUsagePolicy = Object.freeze({
  maximumRows: 1000000,
  maximumBytes: 268435456,
  maxFileBytes: 10485760,
  retainedFiles: 32,
});

const validConcurrency = (value) =>
  Number.isSafeInteger(value) && ((value >= 1 && value <= 16) || [100, 500, 1000].includes(value));

/** Explicit high-concurrency selections do not imply achieved load or capacity acceptance. */
export function graphqlSustainedPlan(args) {
  assert.ok(['--verify', '--smoke', '--measure'].includes(args[0]));
  const settings = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(
      [
        '--output',
        '--scenario',
        '--protocol',
        '--rate',
        '--concurrency',
        '--load',
        '--max-observations',
        '--max-raw-bytes',
        '--max-export-bytes',
      ].includes(args[index]),
    );
    assert.equal(settings.has(args[index]), false);
    assert.equal(typeof args[index + 1], 'string');
    settings.set(args[index], args[index + 1]);
  }
  const output = settings.get('--output'),
    scenario = settings.get('--scenario'),
    protocol = settings.get('--protocol') ?? 'https',
    load = settings.get('--load') ?? 'open',
    rate = load === 'closed' ? null : Number(settings.get('--rate') ?? 2),
    concurrency = Number(settings.get('--concurrency') ?? 1),
    maxObservations = Number(settings.get('--max-observations') ?? 200000),
    maxRawBytes = Number(settings.get('--max-raw-bytes') ?? 16777216),
    maxExportBytes = Number(settings.get('--max-export-bytes') ?? 33554432);
  assert.ok(typeof output === 'string' && isAbsolute(output));
  assert.ok(graphqlSustainedScenarios.includes(scenario));
  assert.ok(['http', 'https'].includes(protocol));
  assert.ok(validConcurrency(concurrency));
  assert.ok(['open', 'closed'].includes(load));
  assert.ok(concurrency <= 16 || scenario === 'simple-query');
  assert.ok(load === 'open' || scenario === 'simple-query');
  if (load === 'closed')
    assert.equal(settings.has('--rate'), false, 'Closed-loop clients have no offered-rate setting');
  else
    assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= (concurrency > 16 ? 10000 : 50));
  assert.ok(
    Number.isSafeInteger(maxObservations) && maxObservations >= 1 && maxObservations <= 1000000,
  );
  assert.ok(Number.isSafeInteger(maxRawBytes) && maxRawBytes >= 128 && maxRawBytes <= 67108864);
  assert.ok(
    Number.isSafeInteger(maxExportBytes) &&
      maxExportBytes >= 1048576 &&
      maxExportBytes <= 134217728,
    'Select a finite GraphQL export byte capacity from 1 to 128 MiB',
  );
  return Object.freeze({
    kind: args[0].slice(2),
    output,
    scenario,
    protocol,
    rate,
    concurrency,
    load,
    maxObservations,
    maxRawBytes,
    maxExportBytes,
    warmupSeconds: args[0] === '--measure' ? 60 : args[0] === '--smoke' ? 1 : 0,
    measuredSeconds: args[0] === '--measure' ? 180 : args[0] === '--smoke' ? 2 : 0,
  });
}

/** Retain every numeric observation outside IPC; capacity exhaustion is an error. */
export async function createGraphqlRawWriter(path, maximumBytes = 16777216) {
  assert.ok(isAbsolute(path));
  assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes >= 128 && maximumBytes <= 67108864);
  const handle = await open(
    path,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  const digest = createHash('sha256');
  let bytes = 0,
    count = 0,
    closed = false,
    queue = Promise.resolve(),
    failure,
    chunk = Buffer.alloc(65536),
    used = 0;
  // Schedule bounded byte chunks instead of retaining a promise chain per observation.
  const seal = () => {
    if (used === 0) return;
    const content = chunk.subarray(0, used);
    chunk = Buffer.alloc(65536);
    used = 0;
    queue = queue
      .then(async () => {
        if (failure) throw failure;
        let offset = 0;
        while (offset < content.length) {
          const result = await handle.write(content, offset, content.length - offset);
          assert.ok(result.bytesWritten > 0);
          offset += result.bytesWritten;
        }
        digest.update(content);
      })
      .catch((error) => {
        failure = error;
      });
  };
  return {
    append(record) {
      assert.equal(closed, false);
      assert.deepEqual(Object.keys(record).sort(), ['elapsedMs', 'error', 'index', 'tenantIndex']);
      assert.ok(Number.isFinite(record.elapsedMs) && record.elapsedMs >= 0);
      assert.ok(Number.isSafeInteger(record.index) && record.index >= 0);
      assert.ok([0, 1].includes(record.tenantIndex));
      assert.ok([null, 'operation'].includes(record.error));
      const encoded = Buffer.from(JSON.stringify(record) + '\n');
      if (bytes + encoded.length > maximumBytes)
        throw Object.assign(new Error('The GraphQL raw observation capacity is exhausted'), {
          code: 'ERR_BENCHMARK_CAPACITY',
        });
      bytes += encoded.length;
      count++;
      let offset = 0;
      while (offset < encoded.length) {
        const length = Math.min(chunk.length - used, encoded.length - offset);
        encoded.copy(chunk, used, offset, offset + length);
        used += length;
        offset += length;
        if (used === chunk.length) seal();
      }
    },
    async close() {
      assert.equal(closed, false);
      closed = true;
      try {
        seal();
        await queue;
        if (failure) throw failure;
        return { count, bytes, sha256: digest.digest('hex') };
      } finally {
        await handle.close();
      }
    },
  };
}

/** Open offers do not queue; each closed-loop client owns at most one active operation. */
export async function graphqlSustainedOffers(
  work,
  { rate, seconds, concurrency, load = 'open', maxObservations = 200000 },
  raw,
  dependencies = {},
) {
  const now = dependencies.now ?? (() => performance.now()),
    wait = dependencies.wait ?? delay;
  assert.ok(validConcurrency(concurrency));
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 180);
  assert.ok(['open', 'closed'].includes(load));
  assert.ok(
    Number.isSafeInteger(maxObservations) && maxObservations >= 1 && maxObservations <= 1000000,
  );
  if (load === 'open')
    assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= (concurrency > 16 ? 10000 : 50));
  else assert.equal(rate, null);
  const pending = new Set(),
    latencies = [],
    maximumOperations = maxObservations;
  const clientOperations = load === 'closed' ? Array(concurrency).fill(0) : null;
  let schedulingDrops = 0,
    saturationDrops = 0,
    errors = 0,
    fatal,
    startedOperations = 0,
    peakInFlight = 0,
    completedAfterWindow = 0;
  const started = now(),
    deadline = started + seconds * 1000;
  // Native timers may wake early; preserve offered slots and the complete window.
  const waitUntil = async (due) => {
    let remaining = due - now();
    while (remaining > 0) {
      await wait(Math.ceil(remaining));
      remaining = due - now();
    }
  };
  const run = (index, clientIndex) => {
    if (startedOperations >= maximumOperations) {
      fatal ??= Object.assign(new Error('The GraphQL observation capacity is exhausted'), {
        code: 'ERR_BENCHMARK_CAPACITY',
      });
      return Promise.resolve();
    }
    startedOperations++;
    if (clientOperations) clientOperations[clientIndex]++;
    const began = now(),
      tenantIndex = index % 2;
    const task = Promise.resolve()
      .then(() => work(index, tenantIndex))
      .then(
        () => {
          const ended = now(),
            elapsedMs = ended - began;
          latencies.push(elapsedMs);
          if (ended > deadline) completedAfterWindow++;
          raw?.append({ index, tenantIndex, elapsedMs, error: null });
        },
        () => {
          errors++;
          if (now() > deadline) completedAfterWindow++;
          raw?.append({
            index,
            tenantIndex,
            elapsedMs: now() - began,
            error: 'operation',
          });
        },
      )
      .catch((error) => {
        fatal ??= error;
      })
      .finally(() => pending.delete(task));
    pending.add(task);
    peakInFlight = Math.max(peakInFlight, pending.size);
    return task;
  };
  let offered;
  if (load === 'open') {
    offered = rate * seconds;
    for (let index = 0; index < offered; index++) {
      if (fatal) break;
      const due = started + (index * 1000) / rate;
      await waitUntil(due);
      if (now() - due > 1000 / rate) {
        schedulingDrops++;
        continue;
      }
      if (pending.size >= concurrency) {
        saturationDrops++;
        continue;
      }
      void run(index);
    }
    if (!fatal) await waitUntil(deadline);
  } else {
    let index = 0;
    await Promise.all(
      Array.from({ length: concurrency }, async (_value, clientIndex) => {
        while (!fatal && now() < deadline) await run(index++, clientIndex);
      }),
    );
    offered = startedOperations;
  }
  await Promise.all(pending);
  if (fatal) throw fatal;
  const ended = now(),
    elapsedMs = ended - started;
  assert.equal(startedOperations, latencies.length + errors);
  return {
    load,
    offered,
    started: startedOperations,
    completed: latencies.length,
    errors,
    schedulingDrops,
    saturationDrops,
    pending: pending.size,
    peakInFlight,
    logicalClients: load === 'closed' ? concurrency : null,
    clientOperations,
    observationCapacity: maximumOperations,
    schedulingWindowMs: seconds * 1000,
    drainElapsedMs: Math.max(0, ended - deadline),
    completedAfterWindow,
    elapsedMs,
    throughputOpsPerSecond: offered ? latencies.length / (elapsedMs / 1000) : null,
    errorRate: startedOperations ? errors / startedOperations : null,
    latencyMs: latencies.length
      ? {
          p50: quantile(latencies, 0.5),
          p95: quantile(latencies, 0.95),
          p99: quantile(latencies, 0.99),
          max: latencies.reduce((maximum, value) => Math.max(maximum, value), 0),
        }
      : null,
  };
}
