// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { KitError } from '@arkenivajs/core';
import { subscriptionTimer } from '../../dist/subscription-timer.js';

test('Invalid subscription deadlines allocate no timer or callback work', (t) => {
  let timers = 0,
    effects = 0;
  t.mock.method(globalThis, 'setTimeout', () => {
    timers++;
    throw new Error('An invalid deadline must not schedule a timer');
  });
  for (const duration of [0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(
      () => subscriptionTimer(duration, () => effects++),
      (error: unknown) => error instanceof KitError && error.code === 'EK_GQL_CONFIG',
    );
  assert.equal(timers, 0);
  assert.equal(effects, 0);
});

test('Long subscription deadlines rearm within the native bound and expire once', (t) => {
  let now = 100,
    effects = 0,
    unrefs = 0;
  const pending: { work: () => void; delay: number | undefined }[] = [];
  t.mock.method(performance, 'now', () => now);
  t.mock.method(globalThis, 'setTimeout', ((work: () => void, delay?: number) => {
    pending.push({ work, delay });
    return {
      unref() {
        unrefs++;
      },
    } as unknown as ReturnType<typeof setTimeout>;
  }) as typeof setTimeout);
  t.mock.method(globalThis, 'clearTimeout', () => undefined);
  const cancel = subscriptionTimer(2147483648, () => effects++);
  assert.equal(pending[0]?.delay, 2147483647);
  now += 2147483647;
  pending[0]!.work();
  assert.equal(effects, 0, 'The first native timer must not expire a longer deadline');
  assert.equal(pending[1]?.delay, 1);
  now++;
  pending[1]!.work();
  pending[1]!.work();
  assert.equal(effects, 1, 'A queued duplicate callback must not repeat sensitive expiry work');
  assert.equal(unrefs, 2);
  cancel();
});

test('A callback already queued when cancellation wins cannot execute expiry work', (t) => {
  let now = 100,
    effects = 0,
    cleared = 0,
    queued: (() => void) | undefined;
  t.mock.method(performance, 'now', () => now);
  t.mock.method(globalThis, 'setTimeout', ((work: () => void) => {
    queued = work;
    return { unref() {} } as unknown as ReturnType<typeof setTimeout>;
  }) as typeof setTimeout);
  t.mock.method(globalThis, 'clearTimeout', () => {
    cleared++;
  });
  const cancel = subscriptionTimer(10, () => effects++);
  cancel();
  now += 11;
  queued!();
  assert.equal(cleared, 1);
  assert.equal(effects, 0);
});
