// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mfaPlan, mfaOffers, qualifyMfaOffers } from '../mfa-load-policy.mjs';

function clock(advance = (ms) => ms) {
  let time = 0;
  return {
    now: () => time,
    async wait(ms) {
      time += advance(ms);
      for (let turn = 0; turn < 12; turn++) await Promise.resolve();
    },
  };
}

test('Legacy MFA selections retain their serial mode and independent offered selection is explicit', () => {
  assert.deepEqual(mfaPlan(['--smoke', '/private/legacy']), {
    full: false,
    output: '/private/legacy',
    offeredRate: undefined,
  });
  assert.deepEqual(mfaPlan(['--full', '/private/legacy']), {
    full: true,
    output: '/private/legacy',
    offeredRate: undefined,
  });
  assert.deepEqual(mfaPlan(['--offered-smoke', '--rate', '5', '--output', '/private/offered']), {
    full: false,
    output: '/private/offered',
    offeredRate: 5,
  });
  assert.deepEqual(mfaPlan(['--offered-smoke', '--output', '/private/offered', '--rate', '20']), {
    full: false,
    output: '/private/offered',
    offeredRate: 20,
  });
});

for (const rate of ['0', '21', '1.5', 'NaN', '05', '+5', ' 5', 'Infinity'])
  test(`MFA offered selection refuses noncanonical or unbounded rate ${JSON.stringify(rate)}`, () => {
    assert.throws(() =>
      mfaPlan(['--offered-smoke', '--rate', rate, '--output', '/private/offered']),
    );
  });

test('MFA offered selection refuses repeated, missing and unrelated options before work', () => {
  for (const args of [
    [],
    ['--offered-smoke'],
    ['--offered-smoke', '--rate', '5', '--rate', '5'],
    ['--offered-smoke', '--rate', '5', '--output', 'relative'],
    ['--offered-smoke', '--rate', '5', '--output', '/private/../offered'],
    ['--full', '--rate', '5', '--output', '/private/offered'],
    ['--offered-smoke', '--unknown', '5', '--output', '/private/offered'],
  ])
    assert.throws(() => mfaPlan(args));
});

test('MFA fixed offers preserve twenty slots and the complete four-second window', async () => {
  const c = clock();
  let calls = 0;
  const record = await mfaOffers(
    () => {
      calls++;
    },
    5,
    c,
  );
  qualifyMfaOffers(record, 5);
  assert.equal(calls, 20);
  assert.equal(record.elapsedMs, 4000);
  assert.equal(record.pending, 0);
});

test('MFA early timer wakes do not shorten offered slots or the final window', async () => {
  const record = await mfaOffers(
    () => undefined,
    5,
    clock((ms) => Math.max(1, Math.floor(ms / 2))),
  );
  qualifyMfaOffers(record, 5);
  assert.equal(record.elapsedMs, 4000);
});

test('MFA input preparation holds admission and saturated slots never create queued preparations', async () => {
  let release,
    preparations = 0;
  const gate = new Promise((resolve) => {
      release = resolve;
    }),
    c = clock();
  const record = await mfaOffers(
    async () => {
      preparations++;
      await gate;
    },
    5,
    {
      now: c.now,
      async wait(ms) {
        await c.wait(ms);
        if (c.now() >= 4000) release();
      },
    },
  );
  assert.equal(preparations, 1);
  assert.equal(record.offered, 20);
  assert.equal(record.completed, 1);
  assert.equal(record.saturationDrops, 19);
  assert.equal(record.schedulingDrops, 0);
  assert.equal(record.errors, 0);
  assert.equal(record.pending, 0);
  assert.throws(() => qualifyMfaOffers(record, 5), /discarded slots/);
});

test('MFA late slots are discarded without catch-up calls and remain disqualified', async () => {
  let wake = 0,
    calls = 0;
  const record = await mfaOffers(
    () => {
      calls++;
    },
    5,
    clock((ms) => ms + (++wake === 1 ? 601 : 0)),
  );
  assert.ok(record.schedulingDrops >= 2);
  assert.equal(record.completed, calls);
  assert.equal(record.completed + record.saturationDrops + record.schedulingDrops, 20);
  assert.equal(record.pending, 0);
  assert.throws(() => qualifyMfaOffers(record, 5));
});

test('MFA provider failures remain errors and never expose provider text in retained slot metadata', async () => {
  const privateText = 'Owned provider failure detail must remain private';
  const record = await mfaOffers(
    () => {
      throw new Error(privateText);
    },
    5,
    clock(),
  );
  assert.equal(record.errors, 20);
  assert.equal(record.completed, 0);
  assert.deepEqual(record.errorClasses, { other: 20 });
  assert.equal(JSON.stringify(record).includes(privateText), false);
  assert.throws(() => qualifyMfaOffers(record, 5));
});

test('MFA load qualification rejects missing offers, short windows and corrupt sample accounting', async () => {
  const record = await mfaOffers(() => undefined, 5, clock());
  for (const patch of [
    { offered: 19 },
    { elapsedMs: 3999 },
    { rawLatencyMs: [] },
    { rawLatencyMs: Array(20).fill(NaN) },
    { concurrency: 2 },
    { pending: 1 },
  ])
    assert.throws(() => qualifyMfaOffers({ ...record, ...patch }, 5));
  for (const rate of [0, 21, NaN, 1.5])
    await assert.rejects(mfaOffers(() => assert.fail('Invalid rates cannot invoke work'), rate));
});

for (const scenario of ['totp.verify', 'webauthn.verify', 'challenge.store'])
  test(`Sustained MFA requires an explicit single scenario: ${scenario}`, () => {
    assert.deepEqual(
      mfaPlan([
        '--offered-measure',
        '--rate',
        '2',
        '--scenario',
        scenario,
        '--output',
        '/private/sustained',
      ]),
      {
        full: true,
        output: '/private/sustained',
        offeredRate: 2,
        scenario,
      },
    );
  });

for (const seconds of [60, 180])
  test(`Sustained MFA preserves the complete ${seconds}-second offered window after early timer wakes`, async () => {
    const record = await mfaOffers(
      () => undefined,
      2,
      clock((ms) => Math.max(1, Math.floor(ms / 2))),
      seconds,
    );
    qualifyMfaOffers(record, 2, seconds);
    assert.equal(record.offered, seconds * 2);
    assert.equal(record.completed, seconds * 2);
    assert.equal(record.elapsedMs, seconds * 1000);
    assert.throws(() => qualifyMfaOffers({ ...record, elapsedMs: seconds * 1000 - 1 }, 2, seconds));
  });

test('Sustained MFA refuses implicit scenario expansion and unsupported phase durations', async () => {
  for (const args of [
    ['--offered-measure', '--rate', '2', '--output', '/private/sustained'],
    ['--offered-measure', '--rate', '2', '--scenario', 'all', '--output', '/private/sustained'],
    [
      '--offered-measure',
      '--rate',
      '2',
      '--scenario',
      'totp.verify',
      '--scenario',
      'webauthn.verify',
    ],
    [
      '--offered-smoke',
      '--rate',
      '2',
      '--scenario',
      'totp.verify',
      '--output',
      '/private/sustained',
    ],
  ])
    assert.throws(() => mfaPlan(args));
  for (const seconds of [0, 5, 59, 61, 179, 181, 3600, NaN])
    await assert.rejects(
      mfaOffers(() => assert.fail('Invalid phase cannot invoke work'), 2, clock(), seconds),
    );
});
