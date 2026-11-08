// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { routingUpstreamPlan } from '../routing-upstream.mjs';

test('Approved upstream measurement declares unchanged common finite60/180 windows without executing them', () => {
  const plan = routingUpstreamPlan([
    '--measure',
    '--output',
    '/tmp/owned-upstream-report',
    '--rate',
    '50',
    '--concurrency',
    '4',
  ]);
  assert.equal(plan.warmupSeconds, 60);
  assert.equal(plan.measuredSeconds, 180);
  assert.equal(plan.rate, 50);
  assert.equal(plan.concurrency, 4);
  assert.equal(Object.isFrozen(plan), true);
  for (const args of [
    ['--measure', '--output', '/tmp/owned-upstream-report'],
    ['--measure', '--output', '/tmp/owned-upstream-report', '--rate', '51', '--concurrency', '4'],
    ['--smoke', '--output', '/tmp/owned-upstream-report', '--concurrency', '5'],
    ['--verify', '--output', '/tmp/owned-upstream-report', '--scenario', 'authorized-status'],
    [
      '--verify',
      '--output',
      '/tmp/owned-upstream-report',
      '--origin',
      'https://unapproved.invalid',
    ],
  ])
    assert.throws(() => routingUpstreamPlan(args));
});
