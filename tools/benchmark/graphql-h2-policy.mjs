// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { graphqlSustainedPlan } from './graphql-sustained-policy.mjs';

/** Explicit transport selection never changes in response to observed capacity. */
export function graphqlH2Plan(args) {
  let transport;
  const forwarded = [args[0]];
  for (let index = 1; index < args.length; index += 2) {
    if (args[index] === '--transport') {
      assert.equal(transport, undefined);
      transport = args[index + 1];
    } else {
      assert.ok(
        ['--output', '--rate', '--concurrency', '--max-observations', '--max-raw-bytes'].includes(
          args[index],
        ),
      );
      forwarded.push(args[index], args[index + 1]);
    }
  }
  assert.ok(['http2', 'http1-fallback'].includes(transport));
  const plan = graphqlSustainedPlan([
    ...forwarded,
    '--scenario',
    'simple-query',
    '--protocol',
    'https',
  ]);
  assert.ok(plan.concurrency <= 16);
  if (plan.kind === 'measure') assert.ok(args.includes('--rate') && args.includes('--concurrency'));
  return Object.freeze({ ...plan, transport });
}
