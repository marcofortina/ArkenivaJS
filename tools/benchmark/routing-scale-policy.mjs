// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { routingSustainedPlan } from './routing-sustained-policy.mjs';

/** Admit only the three reviewed finite registry shapes, before allocating a catalog. */
export function routingScaleCount(value) {
  assert.ok([1, 100, 10000].includes(value), 'Select exactly 1, 100 or 10000 registry bindings');
  return value;
}

export function routingScalePlan(args) {
  const forwarded = [args[0]];
  let bindings;
  for (let index = 1; index < args.length; index += 2) {
    if (args[index] === '--bindings') {
      assert.equal(bindings, undefined, 'Duplicate scale size');
      assert.ok(['1', '100', '10000'].includes(args[index + 1]), 'Select an exact scale size');
      bindings = Number(args[index + 1]);
    } else forwarded.push(args[index], args[index + 1]);
  }
  return Object.freeze({
    ...routingSustainedPlan([...forwarded, '--scenario', 'local-dispatch']),
    bindings: routingScaleCount(bindings),
  });
}
