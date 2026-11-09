// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

export const cryptoOperations = Object.freeze([
  'encrypt',
  'decrypt',
  'hmac',
  'verifyMac',
  'signEd25519',
  'verifyEd25519',
  'signP256',
  'verifyP256',
]);

/** Keep the existing eight-operation smoke and CPU diagnostic selections unchanged. */
export function cryptoPlan(args) {
  assert.ok(Array.isArray(args));
  if (args.length === 2 && ['--smoke', '--profile-standard'].includes(args[0]))
    return { output: args[1], profiling: args[0] === '--profile-standard' };
  const sustained = pureSustainedPlan(args, cryptoOperations);
  assert.equal(sustained.batchSize, 1, 'Cryptographic offers require exactly one call');
  return { output: sustained.output, profiling: false, sustained };
}

/** Startup reads four keys in the framework; public-key verification reads no secret. */
export function cryptoExpectedProviderReads(mode, operation, offeredCalls) {
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  assert.ok(cryptoOperations.includes(operation));
  assert.ok(Number.isSafeInteger(offeredCalls) && offeredCalls >= 0 && offeredCalls <= 4800);
  const publicVerification = ['verifyEd25519', 'verifyP256'].includes(operation);
  return (mode === 'BASELINE' ? 0 : 4) + (publicVerification ? 0 : 5 + offeredCalls);
}
