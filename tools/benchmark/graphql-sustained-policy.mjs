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

/** This first functional slice does not claim the separate 100/500/1000-client matrix. */
export function graphqlSustainedPlan(args) {
  assert.ok(['--verify', '--smoke', '--measure'].includes(args[0]));
  const settings = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(
      ['--output', '--scenario', '--protocol', '--rate', '--concurrency'].includes(args[index]),
    );
    assert.equal(settings.has(args[index]), false);
    assert.equal(typeof args[index + 1], 'string');
    settings.set(args[index], args[index + 1]);
  }
  const output = settings.get('--output'),
    scenario = settings.get('--scenario'),
    protocol = settings.get('--protocol') ?? 'https',
    rate = Number(settings.get('--rate') ?? 2),
    concurrency = Number(settings.get('--concurrency') ?? 1);
  assert.ok(typeof output === 'string' && isAbsolute(output));
  assert.ok(graphqlSustainedScenarios.includes(scenario));
  assert.ok(['http', 'https'].includes(protocol));
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 50);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 16);
  return Object.freeze({
    kind: args[0].slice(2),
    output,
    scenario,
    protocol,
    rate,
    concurrency,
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
    failure;
  return {
    append(record) {
      assert.equal(closed, false);
      assert.deepEqual(Object.keys(record).sort(), ['elapsedMs', 'error', 'index', 'tenantIndex']);
      assert.ok(Number.isFinite(record.elapsedMs) && record.elapsedMs >= 0);
      assert.ok(Number.isSafeInteger(record.index) && record.index >= 0);
      assert.ok([0, 1].includes(record.tenantIndex));
      assert.ok([null, 'operation'].includes(record.error));
      const encoded = Buffer.from(JSON.stringify(record) + '\n');
      assert.ok(
        bytes + encoded.length <= maximumBytes,
        'The GraphQL raw observation capacity is exhausted',
      );
      bytes += encoded.length;
      count++;
      queue = queue
        .then(async () => {
          if (failure) throw failure;
          let offset = 0;
          while (offset < encoded.length) {
            const result = await handle.write(encoded, offset, encoded.length - offset);
            assert.ok(result.bytesWritten > 0);
            offset += result.bytesWritten;
          }
          digest.update(encoded);
        })
        .catch((error) => {
          failure = error;
        });
    },
    async close() {
      assert.equal(closed, false);
      closed = true;
      try {
        await queue;
        if (failure) throw failure;
        return { count, bytes, sha256: digest.digest('hex') };
      } finally {
        await handle.close();
      }
    },
  };
}

/** Fixed offers never silently become a completion-paced load or an unbounded queue. */
export async function graphqlSustainedOffers(work, { rate, seconds, concurrency }, raw) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 50);
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 180);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 16);
  const offered = rate * seconds,
    pending = new Set(),
    latencies = [];
  let schedulingDrops = 0,
    saturationDrops = 0,
    errors = 0,
    fatal;
  const started = performance.now();
  for (let index = 0; index < offered; index++) {
    if (fatal) break;
    const due = started + (index * 1000) / rate;
    if (due > performance.now()) await delay(due - performance.now());
    if (performance.now() - due > 1000 / rate) {
      schedulingDrops++;
      continue;
    }
    if (pending.size >= concurrency) {
      saturationDrops++;
      continue;
    }
    const began = performance.now(),
      tenantIndex = index % 2;
    const task = Promise.resolve()
      .then(() => work(index, tenantIndex))
      .then(
        () => {
          const elapsedMs = performance.now() - began;
          latencies.push(elapsedMs);
          raw?.append({ index, tenantIndex, elapsedMs, error: null });
        },
        () => {
          errors++;
          raw?.append({
            index,
            tenantIndex,
            elapsedMs: performance.now() - began,
            error: 'operation',
          });
        },
      )
      .catch((error) => {
        fatal ??= error;
      })
      .finally(() => pending.delete(task));
    pending.add(task);
  }
  const remaining = started + seconds * 1000 - performance.now();
  if (remaining > 0) await delay(remaining);
  await Promise.all(pending);
  if (fatal) throw fatal;
  const elapsedMs = performance.now() - started;
  return {
    offered,
    completed: latencies.length,
    errors,
    schedulingDrops,
    saturationDrops,
    pending: pending.size,
    elapsedMs,
    throughputOpsPerSecond: offered ? latencies.length / (elapsedMs / 1000) : null,
    errorRate: latencies.length + errors ? errors / (latencies.length + errors) : null,
    latencyMs: latencies.length
      ? {
          p50: quantile(latencies, 0.5),
          p95: quantile(latencies, 0.95),
          p99: quantile(latencies, 0.99),
          max: Math.max(...latencies),
        }
      : null,
  };
}
