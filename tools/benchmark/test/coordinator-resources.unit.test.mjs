// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { observeCoordinatorResources } from '../coordinator-resources.mjs';

import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test('A short coordinator window reports unavailable delay as null and closes exactly once', async () => {
  const observer = observeCoordinatorResources(),
    resource = await observer.finishAsync();
  checkCoordinatorResource(resource);
  assert.equal(resource.eventLoop.delaySamples, 0);
  assert.equal(resource.memory.samples, 2);
  await assert.rejects(observer.finishAsync(), /close exactly once/);
});

test('A coordinator window retains bounded numeric summaries through real asynchronous work', async () => {
  const observer = observeCoordinatorResources(),
    deadline = performance.now() + 175;
  // Timer wakeups do not guarantee that the monotonic deadline has elapsed.
  while (performance.now() < deadline)
    await setTimeout(Math.max(1, Math.ceil(deadline - performance.now())));
  const resource = await observer.finishAsync();
  checkCoordinatorResource(resource);
  assert.ok(resource.elapsedMs >= 175);
  assert.ok(resource.memory.samples >= 3);
  assert.equal(Array.isArray(resource.memory), false);
  const encoded = JSON.stringify(resource);
  await setTimeout(75);
  assert.equal(JSON.stringify(resource), encoded);
});
