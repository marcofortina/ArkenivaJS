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

export const routingSustainedModes = Object.freeze([
  'BASELINE',
  'FRAMEWORK',
  'STANDARD',
  'DETAILED',
]);
export const routingSustainedScenarios = Object.freeze([
  'local-dispatch',
  'capability-discovery',
  'authorized-status',
]);

/** Operator-selected common load never changes in response to a slower profile. */
export function routingSustainedPlan(args) {
  assert.ok(['--verify', '--smoke', '--measure'].includes(args[0]), 'Unsupported routing mode');
  const settings = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(['--output', '--scenario', '--rate', '--concurrency'].includes(args[index]));
    assert.equal(settings.has(args[index]), false, 'Duplicate routing setting');
    assert.equal(typeof args[index + 1], 'string', 'A routing setting requires a value');
    settings.set(args[index], args[index + 1]);
  }
  const output = settings.get('--output'),
    scenario = settings.get('--scenario');
  assert.ok(
    typeof output === 'string' && isAbsolute(output),
    'Use an absolute external output directory',
  );
  assert.ok(routingSustainedScenarios.includes(scenario), 'Select an existing routing scenario');
  if (args[0] === '--measure')
    assert.ok(
      settings.has('--rate') && settings.has('--concurrency'),
      'Measured routing requires explicit common rate and concurrency',
    );
  const integer = (name, fallback, maximum) => {
    const encoded = settings.get(name) ?? String(fallback);
    assert.match(encoded, /^[1-9][0-9]*$/);
    const value = Number(encoded);
    assert.ok(
      Number.isSafeInteger(value) && value <= maximum,
      'Routing load is outside its finite bounds',
    );
    return value;
  };
  return Object.freeze({
    kind: args[0].slice(2),
    output,
    scenario,
    rate: integer('--rate', 2, 50),
    concurrency: integer('--concurrency', 1, 4),
    warmupSeconds: args[0] === '--measure' ? 60 : args[0] === '--smoke' ? 1 : 0,
    measuredSeconds: args[0] === '--measure' ? 180 : args[0] === '--smoke' ? 2 : 0,
  });
}

/** Every retained artifact is exclusive, private, bounded and fully drained before close. */
export async function createRoutingPrivateWriter(path, maximumBytes = 16777216) {
  assert.ok(isAbsolute(path));
  assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes >= 128 && maximumBytes <= 67108864);
  const handle = await open(
      path,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    ),
    digest = createHash('sha256');
  let bytes = 0,
    records = 0,
    closed = false,
    queue = Promise.resolve(),
    failure;
  return {
    append(value) {
      assert.equal(closed, false);
      const encoded = Buffer.from(JSON.stringify(value) + '\n');
      assert.ok(bytes + encoded.length <= maximumBytes, 'Routing observation capacity exceeded');
      bytes += encoded.length;
      records++;
      queue = queue
        .then(async () => {
          if (failure) throw failure;
          let offset = 0;
          while (offset < encoded.length) {
            const written = await handle.write(encoded, offset, encoded.length - offset);
            assert.ok(written.bytesWritten > 0);
            offset += written.bytesWritten;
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
        return { bytes, records, sha256: digest.digest('hex') };
      } finally {
        await handle.close();
      }
    },
  };
}

export function assertRoutingSample(row) {
  assert.deepEqual(Object.keys(row).sort(), [
    'elapsedMs',
    'index',
    'lagMs',
    'status',
    'tenantIndex',
  ]);
  assert.ok(Number.isSafeInteger(row.index) && row.index >= 0 && row.index < 9000);
  assert.ok([0, 1].includes(row.tenantIndex));
  assert.ok(['ok', 'operation-error', 'scheduling-drop', 'saturation-drop'].includes(row.status));
  assert.ok(Number.isFinite(row.lagMs) && row.lagMs >= 0);
  assert.ok(row.elapsedMs === null || (Number.isFinite(row.elapsedMs) && row.elapsedMs >= 0));
  assert.equal(row.elapsedMs === null, row.status.endsWith('-drop'));
}

/** The optional trusted clock is for deterministic scheduler tests, never a CLI input. */
export async function routingSustainedOffers(
  work,
  { rate, seconds, concurrency },
  raw,
  clock = {},
) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 50);
  assert.ok(Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= 180);
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 4);
  const now = clock.now ?? (() => performance.now()),
    wait = clock.wait ?? delay,
    offered = rate * seconds,
    pending = new Set(),
    latencies = [];
  let schedulingDrops = 0,
    saturationDrops = 0,
    errors = 0,
    maximumOfferLagMs = 0,
    maximumActive = 0,
    fatal;
  const started = now();
  // Native timers may wake early; preserve each offered slot and the complete window.
  const waitUntil = async (deadline) => {
    let remaining = deadline - now();
    while (remaining > 0) {
      await wait(Math.ceil(remaining));
      remaining = deadline - now();
    }
  };
  const append = (row) => {
    assertRoutingSample(row);
    raw?.append(row);
  };
  for (let index = 0; index < offered; index++) {
    if (fatal) break;
    const due = started + (index * 1000) / rate;
    await waitUntil(due);
    const lagMs = Math.max(0, now() - due),
      tenantIndex = index % 2;
    maximumOfferLagMs = Math.max(maximumOfferLagMs, lagMs);
    if (lagMs > 1000 / rate) {
      schedulingDrops++;
      append({ index, tenantIndex, status: 'scheduling-drop', elapsedMs: null, lagMs });
      continue;
    }
    if (pending.size >= concurrency) {
      saturationDrops++;
      append({ index, tenantIndex, status: 'saturation-drop', elapsedMs: null, lagMs });
      continue;
    }
    const began = now();
    const task = Promise.resolve()
      .then(() => work(index, tenantIndex))
      .then(
        () => {
          const elapsedMs = now() - began;
          latencies.push(elapsedMs);
          append({ index, tenantIndex, status: 'ok', elapsedMs, lagMs });
        },
        () => {
          errors++;
          append({
            index,
            tenantIndex,
            status: 'operation-error',
            elapsedMs: now() - began,
            lagMs,
          });
        },
      )
      .catch((error) => {
        fatal ??= error;
      })
      .finally(() => pending.delete(task));
    pending.add(task);
    maximumActive = Math.max(maximumActive, pending.size);
  }
  await waitUntil(started + seconds * 1000);
  await Promise.all(pending);
  if (fatal) throw fatal;
  const elapsedMs = now() - started;
  return {
    offered,
    completed: latencies.length,
    errors,
    schedulingDrops,
    saturationDrops,
    pending: pending.size,
    maximumActive,
    maximumOfferLagMs,
    elapsedMs,
    throughputOpsPerSecond: offered ? (latencies.length * 1000) / elapsedMs : null,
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

export function assertRoutingNoLoss(result) {
  assert.equal(result.completed, result.offered, 'Routing offers did not all complete');
  for (const name of ['errors', 'schedulingDrops', 'saturationDrops', 'pending'])
    assert.equal(result[name], 0, 'Routing loss or outstanding work is not accepted');
}
