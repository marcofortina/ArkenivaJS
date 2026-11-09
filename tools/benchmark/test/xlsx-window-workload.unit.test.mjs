// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataXlsxPlugin, XLSX_CAPABILITY } from '@arkenivajs/data-xlsx';
import { nativeXlsx, xlsxSettings } from '../xlsx-workload.mjs';
import { xlsxWindowWorkload } from '../xlsx-window-workload.mjs';

const fixture = {
  firstSheet: 'Owned comparison data',
  secondSheet: 'Owned comparison other',
  marker: 'owned-xlsx-private-content',
};

test('Checked native and public workbook reads verify rows and close every reader', async () => {
  const app = await createApplication({
    service: { name: 'xlsx-window-test', version: '1.0.0', environment: 'test' },
    plugins: [dataXlsxPlugin(xlsxSettings)],
  });
  try {
    await app.start();
    for (const service of [nativeXlsx(), app.resolve(XLSX_CAPABILITY)]) {
      const active = xlsxWindowWorkload(service, fixture, { maxCalls: 3 }),
        check = active.validate('readFiveRows');
      assert.throws(() => active.validate('unknown'));
      const first = await active.workload.readFiveRows();
      for (const changed of [
        { checkedRows: 4 },
        { checkedSheets: 1 },
        { sourceRetired: false },
        { readerClosed: false },
        { sourceTraversals: 2 },
        { inputBytes: 0 },
        { firstRowMs: null },
        { elapsedMs: NaN },
        { rowsPerSecond: 0 },
      ])
        assert.throws(() => check({ ...first, ...changed }));
      check(first);
      check(await active.workload.readFiveRows());
      check(await active.workload.readFiveRows());
      await assert.rejects(active.workload.readFiveRows());
      const result = active.complete([
        { operation: 'readFiveRows', helperCalls: 2, warmupHelperCalls: 1 },
      ]);
      assert.equal(result.actualCheckedReads, 3);
      assert.equal(result.actualCheckedRows, 15);
      assert.equal(result.actualCheckedSheets, 6);
      assert.equal(result.everyReaderClosed, true);
      assert.equal(result.everySourceRetired, true);
      assert.equal(result.inputUnchanged, true);
      assert.equal(result.retainedWorkbookResultsAfterCompletion, 0);
      for (const key of ['firstRowMs', 'elapsedReaderMs']) {
        assert.equal(result[key].warmup.length, 1);
        assert.equal(result[key].steady.length, 2);
      }
      await assert.rejects(active.workload.readFiveRows());
      assert.throws(() => active.complete([]));
    }
  } finally {
    await app.stop();
  }
});

test('Workbook windows refuse unchecked reads and invalid capacities', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => xlsxWindowWorkload(nativeXlsx(), fixture, { maxCalls }));
  const active = xlsxWindowWorkload(nativeXlsx(), fixture);
  active.validate('readFiveRows');
  await active.workload.readFiveRows();
  await active.workload.readFiveRows();
  assert.throws(() =>
    active.complete([{ operation: 'readFiveRows', helperCalls: 1, warmupHelperCalls: 1 }]),
  );
});

test('Actual workbook contents cannot satisfy a different expected private corpus', async () => {
  const active = xlsxWindowWorkload(nativeXlsx(), {
    ...fixture,
    marker: 'different-expected-content',
  });
  active.validate('readFiveRows');
  await assert.rejects(active.workload.readFiveRows());
  assert.throws(() =>
    active.complete([{ operation: 'readFiveRows', helperCalls: 1, warmupHelperCalls: 1 }]),
  );
});
