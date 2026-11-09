// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataCsvPlugin, CSV_CAPABILITY } from '@arkenivajs/data-csv';
import { nativeCsv, csvSettings } from '../csv-workload.mjs';
import { csvWindowOperations, csvWindowWorkload } from '../csv-window-workload.mjs';

test('Checked native and public CSV windows consume complete streams with bounded numeric observations', async () => {
  const app = await createApplication({
    service: { name: 'csv-window-test', version: '1.0.0', environment: 'test' },
    plugins: [dataCsvPlugin(csvSettings)],
  });
  try {
    await app.start();
    for (const service of [nativeCsv(), app.resolve(CSV_CAPABILITY)])
      for (const operation of csvWindowOperations) {
        const active = csvWindowWorkload(service, { maxCalls: 3 }),
          check = active.validate(operation);
        assert.throws(() => active.validate('unknown'));
        const first = await active.workload[operation]();
        for (const changed of [
          { rows: 255 },
          { sourceRetired: false },
          { digest: 'wrong' },
          { elapsedMs: NaN },
          { firstInputMs: null },
          { sourcePulls: -1 },
          { encodedInputBytes: -1 },
          { observedMaxInputChunkBytes: '1' },
        ])
          assert.throws(() => check({ ...first, ...changed }));
        check(first);
        for (let index = 0; index < 2; index++) check(await active.workload[operation]());
        await assert.rejects(active.workload[operation]());
        const summary = active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]);
        assert.equal(summary.actualCompletedStreams, 3);
        assert.equal(summary.observedTotals.rows, 768);
        assert.equal(summary.inputUnchanged, true);
        assert.equal(summary.everySourceRetired, true);
        assert.equal(summary.retainedStreamPayloadsAfterCompletion, 0);
        assert.equal(summary.firstOutputMs.warmup.length, 1);
        assert.equal(summary.firstOutputMs.steady.length, 2);
        if (operation.startsWith('stringify'))
          assert.equal(summary.firstDataByteMs.steady.length, 2);
        else assert.equal(summary.firstDataByteMs, null);
        await assert.rejects(active.workload[operation]());
      }
  } finally {
    await app.stop();
  }
});

test('CSV window completion rejects unchecked streams and invalid capacity selections', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => csvWindowWorkload(nativeCsv(), { maxCalls }));
  const active = csvWindowWorkload(nativeCsv()),
    operation = csvWindowOperations[0];
  active.validate(operation);
  await active.workload[operation]();
  await active.workload[operation]();
  assert.throws(() => active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
});
