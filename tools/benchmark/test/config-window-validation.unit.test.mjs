// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createConfig } from '@arkenivajs/config';
import { configOptions, nativeConfig } from '../config-workload.mjs';
import {
  configWindowOperations,
  configWindowValidator,
  configWindowWorkload,
} from '../config-window-validation.mjs';

test('Checked native and public configuration reads preserve the actual fixed corpus', async () => {
  for (const service of [nativeConfig(), await createConfig(configOptions())]) {
    const work = configWindowWorkload(service);
    for (const operation of configWindowOperations.filter((value) => value !== 'reload')) {
      const check = configWindowValidator(operation);
      check(await work[operation]());
      assert.throws(() => check(operation === 'has' ? false : undefined));
    }
    const check = configWindowValidator('snapshot');
    assert.throws(() => check({ ...service.snapshot() }));
    assert.throws(() => check(Object.freeze({ ...service.snapshot(), count: 5 })));
  }
  assert.throws(() => configWindowValidator('unknown'));
});

test('Every awaited reload reads back its committed value and rejects stale outcomes', async () => {
  for (const service of [nativeConfig(), await createConfig(configOptions())]) {
    const work = configWindowWorkload(service),
      check = configWindowValidator('reload'),
      before = service.snapshot();
    for (let index = 0; index < 6; index++) check(await work.reload());
    assert.equal(before.count, 4);
    assert.equal(service.get('count'), 1);
    await assert.rejects(service.reload({ count: -1 }));
    assert.equal(service.get('count'), 1);
    const stale = configWindowWorkload({ async reload() {}, get: () => 4 });
    const staleResult = await stale.reload();
    assert.throws(() => configWindowValidator('reload')(staleResult));
    assert.throws(() => configWindowValidator('reload')(4));
    assert.throws(() => configWindowValidator('reload')(undefined));
    assert.throws(() => configWindowValidator('reload')(NaN));
  }
});

test('A failed reload cannot produce a successful readback', async () => {
  let reads = 0;
  const work = configWindowWorkload({
    async reload() {
      throw new Error('Owned reload failure');
    },
    get() {
      reads++;
      return 2;
    },
  });
  await assert.rejects(work.reload(), /Owned reload failure/);
  assert.equal(reads, 0);
});
