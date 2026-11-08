// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  createApiKeyProviderTimingCapture,
  parseApiKeyBenchmarkArguments,
} from '../apikey-provider-timings.mjs';

test('Only explicit closed-profile diagnostics change the existing smoke selection', () => {
  assert.deepEqual(parseApiKeyBenchmarkArguments(['--smoke', '/owned/out']), {
    directory: '/owned/out',
  });
  for (const diagnosticMode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'])
    assert.deepEqual(
      parseApiKeyBenchmarkArguments(['--diagnose-providers', diagnosticMode, '/owned/out']),
      { directory: '/owned/out', diagnosticMode },
    );
  for (const args of [
    [],
    ['--full', '/owned/out'],
    ['--diagnose-providers', 'standard', '/owned/out'],
    ['--diagnose-providers', 'STANDARD'],
    ['--diagnose-providers', 'STANDARD', ''],
    ['--smoke', '/owned/out', 'STANDARD'],
  ])
    assert.throws(() => parseApiKeyBenchmarkArguments(args));
});

test('Provider capture returns the original result and persists only bounded timing metadata', async () => {
  let now = 10;
  const capture = createApiKeyProviderTimingCapture(() => now),
    secret = randomBytes(32).toString('base64url'),
    original = { credential: secret };
  assert.ok(
    (await capture.measure(1, 'store.read', async () => {
      now = 13;
      return original;
    })) === original,
  );
  const snapshot = capture.snapshot();
  assert.deepEqual(snapshot, {
    maximumEntries: 512,
    samples: [{ id: 1, method: 'store.read', elapsedMs: 3, succeeded: true }],
  });
  assert.ok(!JSON.stringify(snapshot).includes(secret));
  assert.ok(
    Object.isFrozen(snapshot) &&
      Object.isFrozen(snapshot.samples) &&
      Object.isFrozen(snapshot.samples[0]),
  );
});

test('Provider rejection retains the same error and never captures its contents', async () => {
  let now = 0;
  const capture = createApiKeyProviderTimingCapture(() => now),
    failure = new Error('Owned provider failure');
  await assert.rejects(
    capture.measure(1, 'store.compareAndSet', async () => {
      now = 7;
      throw failure;
    }),
    (error) => error === failure,
  );
  assert.deepEqual(capture.snapshot().samples, [
    { id: 1, method: 'store.compareAndSet', elapsedMs: 7, succeeded: false },
  ]);
  assert.ok(!JSON.stringify(capture.snapshot()).includes(failure.message));
});

test('Pending operations and duplicate IDs cannot qualify incomplete provider observations', async () => {
  const capture = createApiKeyProviderTimingCapture();
  let release;
  const pending = capture.measure(
    1,
    'hmac.verify',
    () =>
      new Promise((resolve) => {
        release = resolve;
      }),
  );
  assert.throws(() => capture.snapshot());
  await assert.rejects(
    capture.measure(1, 'hmac.verify', () => assert.fail('Duplicate ID invoked a provider')),
  );
  release(true);
  await pending;
  await assert.rejects(
    capture.measure(1, 'hmac.verify', () => assert.fail('Completed ID was reused')),
  );
  assert.equal(capture.snapshot().samples.length, 1);
});

test('Malformed IDs and method names fail before touching a provider', async () => {
  const capture = createApiKeyProviderTimingCapture();
  const forbidden = () => assert.fail('An invalid observation invoked a provider');
  for (const id of [0, -1, 1.5, NaN, Infinity, '1'])
    await assert.rejects(capture.measure(id, 'hmac.digest', forbidden));
  for (const method of ['unknown', 'store.read\0', '', null])
    await assert.rejects(capture.measure(1, method, forbidden));
  assert.equal(capture.snapshot().samples.length, 0);
});

test('Observation overflow fails explicitly before work instead of truncating records', async () => {
  const capture = createApiKeyProviderTimingCapture(() => 0);
  for (let id = 1; id <= 512; id++)
    await capture.measure(id, 'authority.require', async () => true);
  await assert.rejects(
    capture.measure(513, 'authority.require', () => assert.fail('Overflow invoked a provider')),
    /capacity exceeded/,
  );
  assert.equal(capture.snapshot().samples.length, 512);
});

test('Invalid or backwards clocks leave capture unqualified', async () => {
  for (const end of [NaN, Infinity, -1, 9]) {
    let calls = 0;
    const capture = createApiKeyProviderTimingCapture(() => (calls++ === 0 ? 10 : end));
    await assert.rejects(capture.measure(1, 'store.read', async () => true));
    assert.throws(() => capture.snapshot());
  }
  const capture = createApiKeyProviderTimingCapture(() => NaN);
  await assert.rejects(
    capture.measure(1, 'store.read', () =>
      assert.fail('An invalid initial clock invoked a provider'),
    ),
  );
  assert.throws(() => capture.snapshot());
});

test('The real diagnostic CLI refuses missing disposal authority before allocating evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-provider-diagnostic-'));
  try {
    const result = spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL('../apikey.mjs', import.meta.url)),
        '--diagnose-providers',
        'STANDARD',
        join(directory, 'out'),
      ],
      {
        env: { PATH: process.env.PATH, ARKENIVA_POSTGRES_DISPOSABLE: '1' },
        encoding: 'utf8',
        timeout: 10000,
      },
    );
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /Provider diagnostics require an explicitly disposable runner/);
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
