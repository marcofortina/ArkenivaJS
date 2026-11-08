// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { wrongApiKeySecret, expectApiKeyDenial } from '../apikey-denials.mjs';
import { directApiKeyVerifier, isNativeApiKeyDenial } from '../apikey-native.mjs';
import { parseApiKeyBenchmarkArguments } from '../apikey-provider-timings.mjs';
import {
  fixtureSettings,
  application,
  grant,
} from '../../../packages/security-apikey/dist-test/unit/fixture.js';

test('The wrong-secret corpus retains the owned key ID, shape and byte count', () => {
  for (const first of ['A', 'B']) {
    const token =
      'ak1.' + randomUUID() + '.' + first + randomBytes(32).toString('base64url').slice(1);
    const wrong = wrongApiKeySecret(token);
    assert.equal(wrong.length, token.length);
    assert.equal(wrong.split('.')[1], token.split('.')[1]);
    assert.notEqual(wrong.split('.')[2], token.split('.')[2]);
    assert.equal(wrong.split('.')[2].slice(1), token.split('.')[2].slice(1));
  }
  for (const token of ['', 'invalid', 'ak1.' + 'a'.repeat(36) + '.' + 'b'.repeat(43)])
    assert.throws(() => wrongApiKeySecret(token));
});

test('Only the explicit denial mode changes the existing comparison selection', () => {
  assert.deepEqual(parseApiKeyBenchmarkArguments(['--deny-smoke', '/private/new-denials']), {
    directory: '/private/new-denials',
    denied: true,
  });
  assert.deepEqual(parseApiKeyBenchmarkArguments(['--smoke', '/private/new-positive']), {
    directory: '/private/new-positive',
  });
  assert.throws(() => parseApiKeyBenchmarkArguments(['--deny-smoke', 'STANDARD', '/private/out']));
});

test('Real HMAC rejection is recognized in native and public service paths without accepting valid credentials', async () => {
  const f = fixtureSettings(),
    { app, keys } = await application(f.settings);
  try {
    const issued = await keys.issue(f.owner, grant()),
      native = await directApiKeyVerifier({ ...f.settings, store: f.settings.store.store }),
      wrong = wrongApiKeySecret(issued.value);
    assert.deepEqual(await expectApiKeyDenial('BASELINE', native, wrong, {}), { denied: true });
    assert.deepEqual(await expectApiKeyDenial('FRAMEWORK', keys.verify, wrong, {}), {
      denied: true,
    });
    await assert.rejects(
      expectApiKeyDenial('BASELINE', native, issued.value, {}),
      /corpus was accepted/,
    );
    await assert.rejects(
      expectApiKeyDenial('FRAMEWORK', keys.verify, issued.value, {}),
      /corpus was accepted/,
    );
  } finally {
    await app.stop();
  }
});

test('Unavailable storage cannot become an expected native denial', async () => {
  const f = fixtureSettings(),
    { app, keys } = await application(f.settings);
  try {
    const issued = await keys.issue(f.owner, grant()),
      native = await directApiKeyVerifier({ ...f.settings, store: f.settings.store.store });
    f.state.fail = true;
    await assert.rejects(
      expectApiKeyDenial('BASELINE', native, wrongApiKeySecret(issued.value), {}),
      (error) => {
        assert.equal(isNativeApiKeyDenial(error), false);
        return true;
      },
    );
  } finally {
    await app.stop();
  }
});

test('Malformed HMAC results do not count as cryptographic rejection', async () => {
  const f = fixtureSettings(),
    { app, keys } = await application(f.settings);
  try {
    const issued = await keys.issue(f.owner, grant()),
      native = await directApiKeyVerifier({
        ...f.settings,
        store: f.settings.store.store,
        hmac: { ...f.settings.hmac, verify: async () => 'false' },
      });
    await assert.rejects(
      expectApiKeyDenial('BASELINE', native, wrongApiKeySecret(issued.value), {}),
      (error) => {
        assert.equal(isNativeApiKeyDenial(error), false);
        return true;
      },
    );
  } finally {
    await app.stop();
  }
});

test('Forged error codes and successful denial-shaped objects cannot qualify rejection', async () => {
  for (const error of [
    new Error('Owned private failure'),
    Object.assign(new Error('Owned fake denial'), { code: 'EK_APIKEY_INVALID' }),
    { code: 'EK_APIKEY_INVALID' },
  ])
    for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'])
      await assert.rejects(
        expectApiKeyDenial(
          mode,
          async () => {
            throw error;
          },
          'unused',
          {},
        ),
        (caught) => caught === error,
      );
  for (const error of [undefined, null, {}, new Error('Unowned failure')])
    assert.equal(isNativeApiKeyDenial(error), false);
  await assert.rejects(
    expectApiKeyDenial('FRAMEWORK', async () => ({ denied: true }), 'unused', {}),
    /corpus was accepted/,
  );
});

test('Unmarked denial sampling refuses execution before allocating evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-key-denial-authority-'));
  try {
    const result = spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL('../apikey.mjs', import.meta.url)),
        '--deny-smoke',
        join(directory, 'out'),
      ],
      {
        env: { PATH: process.env.PATH, ARKENIVA_POSTGRES_DISPOSABLE: '1' },
        encoding: 'utf8',
        timeout: 10000,
      },
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Denial sampling requires an explicitly disposable runner/);
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
