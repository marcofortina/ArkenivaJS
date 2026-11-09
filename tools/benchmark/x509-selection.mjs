// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

export const certificateOperations = Object.freeze([
  'parse',
  'daysUntilExpiry',
  'getFingerprints',
  'inspectChain',
]);

/** Keep the existing all-operation smoke independent of explicit duration selections. */
export function certificatePlan(args) {
  assert.ok(Array.isArray(args));
  if (args.length === 2 && args[0] === '--smoke') return { output: args[1] };
  const sustained = pureSustainedPlan(args, certificateOperations);
  assert.equal(sustained.batchSize, 1, 'Certificate offers require exactly one call');
  return { output: sustained.output, sustained };
}

/** Each actual chain inspection performs one independent trust check; pure helpers perform none. */
export function certificateExpectedTrustChecks(operation, offeredCalls) {
  assert.ok(certificateOperations.includes(operation));
  assert.ok(Number.isSafeInteger(offeredCalls) && offeredCalls >= 0 && offeredCalls <= 4800);
  return operation === 'inspectChain' ? 5 + offeredCalls : 0;
}
