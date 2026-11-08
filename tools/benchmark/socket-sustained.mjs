// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { routingSustainedOffers } from './routing-sustained-policy.mjs';
import { quantile } from './http-analysis.mjs';

/** Socket offers reuse the existing scheduler without exporting its tenant alternation. */
export async function socketOfferWindow(work, { rate, seconds }, clock) {
  const samples = [];
  const result = await routingSustainedOffers(
    work,
    { rate, seconds, concurrency: 1 },
    {
      append({ index, status, elapsedMs, lagMs }) {
        samples.push({ index, status, elapsedMs, lagMs });
      },
    },
    clock,
  );
  assert.equal(samples.length, result.offered);
  return { ...result, samples };
}

/** Timing plans are internal fixture data; the CLI never accepts arbitrary phase lengths. */
export function socketEchoCounts(fixture) {
  const plan = fixture.sustainedEcho;
  if (plan === undefined)
    return Object.freeze({ measured: 100, warmup: 20, total: 120, maximumRetained: 128 });
  assert.ok(plan && typeof plan === 'object');
  assert.deepEqual(Object.keys(plan).sort(), ['kind', 'rate']);
  assert.ok(['smoke', 'pilot'].includes(plan.kind));
  assert.ok(Number.isSafeInteger(plan.rate) && plan.rate >= 1 && plan.rate <= 8);
  const warmupSeconds = plan.kind === 'pilot' ? 60 : 1,
    measuredSeconds = plan.kind === 'pilot' ? 180 : 2,
    warmup = warmupSeconds * plan.rate,
    measured = measuredSeconds * plan.rate;
  return Object.freeze({
    measured,
    warmup,
    total: measured + warmup,
    maximumRetained: measured + warmup + 8,
    rate: plan.rate,
    warmupSeconds,
    measuredSeconds,
  });
}

/** Preserve complete phase observations; a failed warmup never starts the steady phase. */
export async function measureSocketEcho(work, counts, clock) {
  const noLoss = (phase) =>
    phase.completed === phase.offered &&
    ['errors', 'schedulingDrops', 'saturationDrops', 'pending'].every((key) => phase[key] === 0);
  const warmup = await socketOfferWindow(
    work,
    {
      rate: counts.rate,
      seconds: counts.warmupSeconds,
    },
    clock,
  );
  const measured = noLoss(warmup)
    ? await socketOfferWindow(
        work,
        {
          rate: counts.rate,
          seconds: counts.measuredSeconds,
        },
        clock,
      )
    : null;
  const samples = measured
    ? measured.samples.filter((row) => row.status === 'ok').map((row) => row.elapsedMs)
    : [];
  return {
    accepted: noLoss(warmup) && measured !== null && noLoss(measured),
    sampleCount: samples.length,
    rawLatency: { unit: 'milliseconds', values: samples },
    warmupIterations: warmup.completed,
    latencyNanoseconds: samples.length
      ? {
          p50: quantile(samples, 0.5) * 1e6,
          p95: quantile(samples, 0.95) * 1e6,
          p99: quantile(samples, 0.99) * 1e6,
        }
      : null,
    throughputOpsPerSecond: measured?.throughputOpsPerSecond ?? null,
    lastResultType: 'object',
    loadWindows: { warmup, measured },
    confidenceInterval95: null,
    releaseGate: false,
  };
}
