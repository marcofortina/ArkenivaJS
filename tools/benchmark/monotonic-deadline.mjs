// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';

/** Wait for the complete monotonic interval, including after early native timer wakes. */
export async function waitForBenchmarkDeadline(deadline, dependencies = {}) {
  assert.ok(Number.isFinite(deadline), 'A benchmark deadline must be finite');
  const now = dependencies.now ?? (() => performance.now()),
    wait = dependencies.wait ?? delay;
  let remaining = deadline - now();
  while (remaining > 0) {
    await wait(Math.ceil(remaining));
    remaining = deadline - now();
  }
}
