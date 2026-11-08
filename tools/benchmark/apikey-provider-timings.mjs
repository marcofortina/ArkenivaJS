// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';

const modes = new Set(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);
const methods = new Set([
  'store.read',
  'store.claimOnce',
  'store.compareAndSet',
  'store.atomicBatch',
  'store.listByOwner',
  'store.bumpOwnerEpoch',
  'store.currentOwnerEpoch',
  'hmac.digest',
  'hmac.verify',
  'authority.require',
]);

/** Select a normal smoke or one explicitly named diagnostic profile. */
export function parseApiKeyBenchmarkArguments(args) {
  assert.ok(Array.isArray(args));
  if (args.length === 2 && args[0] === '--smoke') {
    assert.ok(typeof args[1] === 'string' && args[1].length > 0);
    return { directory: args[1] };
  }
  if (args.length === 2 && args[0] === '--deny-smoke') {
    assert.ok(typeof args[1] === 'string' && args[1].length > 0);
    return { directory: args[1], denied: true };
  }
  assert.ok(
    args.length === 3 && args[0] === '--diagnose-providers' && modes.has(args[1]),
    'Use --smoke OUTPUT, --deny-smoke OUTPUT or --diagnose-providers MODE OUTPUT',
  );
  assert.ok(typeof args[2] === 'string' && args[2].length > 0);
  return { directory: args[2], diagnosticMode: args[1] };
}

/** Capture parent-provider wall time without inspecting arguments, results or errors. */
export function createApiKeyProviderTimingCapture(now = () => performance.now()) {
  assert.equal(typeof now, 'function');
  const entries = [],
    seen = new Set(),
    pending = new Set(),
    maximumEntries = 512;
  const clock = () => {
    const value = now();
    assert.ok(Number.isFinite(value) && value >= 0, 'Invalid provider observation clock');
    return value;
  };
  return Object.freeze({
    async measure(id, method, work) {
      assert.ok(
        Number.isSafeInteger(id) && id > 0 && !seen.has(id),
        'Invalid provider observation ID',
      );
      assert.ok(methods.has(method), 'Unknown provider observation method');
      assert.equal(typeof work, 'function');
      assert.ok(seen.size < maximumEntries, 'Provider observation capacity exceeded');
      seen.add(id);
      pending.add(id);
      let started,
        succeeded = false;
      try {
        started = clock();
        const result = await work();
        succeeded = true;
        return result;
      } finally {
        pending.delete(id);
        if (started !== undefined) {
          const ended = clock();
          assert.ok(ended >= started, 'Provider observation clock moved backwards');
          entries.push(Object.freeze({ id, method, elapsedMs: ended - started, succeeded }));
        }
      }
    },
    snapshot() {
      assert.equal(pending.size, 0, 'Provider observations require physical operation completion');
      assert.equal(entries.length, seen.size, 'Provider observation capture is incomplete');
      return Object.freeze({ maximumEntries, samples: Object.freeze([...entries]) });
    },
  });
}
