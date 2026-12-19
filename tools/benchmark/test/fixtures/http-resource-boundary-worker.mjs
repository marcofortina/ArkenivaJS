// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { performance, PerformanceObserver } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { createIssuer } from '../../http-issuer.mjs';
import { startWorker } from '../../http-worker.mjs';

assert.equal(typeof globalThis.gc, 'function');
assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-http-resource-boundary-')),
  issuer = await createIssuer();
let owner, independent, observed;
let stage = 'startup';
try {
  owner = await startWorker({
    mode: 'FRAMEWORK',
    directory,
    issuer: issuer.origin,
    audience: issuer.audience,
    otlpEndpoint: process.env.ARKENIVAJS_OTLP_ENDPOINT,
  });
  globalThis.gc();
  await setImmediate();
  await setImmediate();
  const entries = [];
  independent = new PerformanceObserver((list) => {
    for (const entry of list.getEntries())
      entries.push({ start: entry.startTime, duration: entry.duration });
  });
  independent.observe({ entryTypes: ['gc'] });
  const cpuBase = process.cpuUsage();
  stage = 'begin';
  await owner.begin();
  stage = 'request';
  const response = await globalThis.fetch(owner.address + '/json', {
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(response.status, 200);
  await response.arrayBuffer();
  await setImmediate();
  globalThis.gc();
  stage = 'finish';
  const beforeCapture = performance.now(),
    pending = owner.finish(),
    afterCapture = performance.now(),
    cpuAtCapture = process.cpuUsage(cpuBase),
    outsideMemory = Buffer.alloc(128 * 1048576, 173);
  globalThis.gc();
  const busy = process.cpuUsage();
  let value = 0;
  while (process.cpuUsage(busy).user + process.cpuUsage(busy).system < 20000)
    for (let index = 0; index < 10000; index++) value += Math.sqrt(index + 1);
  const outsideRss = process.memoryUsage().rss,
    result = await pending;
  stage = 'resource-validation';
  observed = result;
  for (const entry of independent.takeRecords())
    entries.push({ start: entry.startTime, duration: entry.duration });
  independent.disconnect();
  independent = undefined;
  const referenceCount = entries.length;
  globalThis.gc();
  await setImmediate();
  await setImmediate();
  assert.equal(entries.length, referenceCount);
  const quality = result.gc.delivery,
    inside = entries.filter(
      (entry) =>
        entry.start >= quality.windowStartMs && entry.start + entry.duration <= quality.windowEndMs,
    ),
    outside = entries.filter((entry) => entry.start >= quality.windowEndMs);
  assert.ok(inside.length >= 1);
  assert.ok(outside.length >= 1);
  assert.equal(result.gc.count, inside.length);
  assert.equal(
    result.gc.durationMs,
    inside.reduce((sum, entry) => sum + entry.duration, 0),
  );
  assert.ok(quality.excludedAfterWindow >= outside.length);
  assert.ok(quality.windowEndMs >= beforeCapture && quality.windowEndMs <= afterCapture);
  for (const field of ['user', 'system'])
    assert.ok(result.cpuDeltaMicros[field] <= cpuAtCapture[field]);
  assert.ok(result.rssBytes.max < outsideRss);
  assert.equal(result.counts.completed, 1);
  assert.equal(result.counts.failed, 0);
  assert.equal(result.counts.active, 0);
  assert.equal(outsideMemory[0], 173);
  assert.ok(Number.isFinite(value));
  process.stdout.write(
    JSON.stringify({
      originalWindowGc: inside.length,
      excludedPostWindowGc: outside.length,
      serverRequests: result.counts.completed,
      outsideCpuExcluded: true,
      outsideMemoryExcluded: true,
    }) + '\n',
  );
} catch (error) {
  process.stdout.write(
    JSON.stringify({
      status: 'REJECTED',
      stage,
      resource: observed
        ? {
            durationMs: observed.durationMs,
            counts: observed.counts,
            cpuDeltaMicros: observed.cpuDeltaMicros,
            rssBytes: observed.rssBytes,
            eventLoop: observed.eventLoop,
            gc: observed.gc,
          }
        : null,
    }) + '\n',
  );
  throw error;
} finally {
  independent?.disconnect();
  try {
    await owner?.close();
  } finally {
    try {
      await issuer.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}
