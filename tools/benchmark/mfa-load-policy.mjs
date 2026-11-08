// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { isAbsolute, resolve } from 'node:path';
import { csrfOffers, qualifyingCsrfLoad } from './csrf-policy.mjs';

/** Preserve legacy serial modes; fixed offers require an explicit bounded selection. */
export function mfaPlan(args) {
  assert.ok(Array.isArray(args));
  if (args.length === 2 && ['--smoke', '--full'].includes(args[0]))
    return { full: args[0] === '--full', output: args[1], offeredRate: undefined };
  assert.equal(args[0], '--offered-smoke');
  assert.equal(args.length, 5);
  const settings = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(['--rate', '--output'].includes(args[index]) && !settings.has(args[index]));
    assert.equal(typeof args[index + 1], 'string');
    settings.set(args[index], args[index + 1]);
  }
  const rate = Number(settings.get('--rate')),
    output = settings.get('--output');
  assert.ok(
    Number.isSafeInteger(rate) &&
      rate >= 1 &&
      rate <= 20 &&
      String(rate) === settings.get('--rate'),
  );
  assert.ok(typeof output === 'string' && isAbsolute(output) && resolve(output) === output);
  return { full: false, output, offeredRate: rate };
}

/** Input preparation owns the same single admission slot as verification; no work is queued. */
export async function mfaOffers(work, rate, dependencies) {
  assert.equal(typeof work, 'function');
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 20);
  return csrfOffers(work, rate, 4, 1, dependencies);
}

/** Complete counts and independent slot accounting are required before load qualification. */
export function qualifyMfaOffers(record, rate) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 20);
  assert.equal(record.offeredRatePerSecond, rate);
  assert.equal(record.concurrency, 1);
  assert.equal(record.offered, rate * 4);
  for (const name of ['completed', 'errors', 'schedulingDrops', 'saturationDrops', 'pending'])
    assert.ok(Number.isSafeInteger(record[name]) && record[name] >= 0);
  assert.equal(
    record.completed + record.errors + record.schedulingDrops + record.saturationDrops,
    record.offered,
  );
  assert.equal(record.rawLatencyMs.length, record.completed);
  assert.ok(record.rawLatencyMs.every((value) => Number.isFinite(value) && value >= 0));
  assert.ok(Number.isFinite(record.elapsedMs) && record.elapsedMs >= 4000);
  assert.equal(qualifyingCsrfLoad(record), true, 'MFA offered load has errors or discarded slots');
}
