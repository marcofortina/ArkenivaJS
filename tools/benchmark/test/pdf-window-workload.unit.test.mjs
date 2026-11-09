// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { documentsPdfPlugin, PDF_CAPABILITY } from '@arkenivajs/documents-pdf';
import { nativePdf, pdfSettings } from '../pdf-workload.mjs';
import { pdfInspectExpected, pdfInspectDescriptor } from '../pdf-fixture.mjs';
import { pdfWindowOperations, pdfWindowWorkload } from '../pdf-window-workload.mjs';

const operation = pdfWindowOperations[0];

test('Checked native and public inspections consume exact metadata and independently verify the document', async () => {
  const app = await createApplication({
    service: { name: 'pdf-window-test', version: '1.0.0', environment: 'test' },
    plugins: [documentsPdfPlugin(pdfSettings)],
  });
  try {
    await app.start();
    for (const service of [nativePdf(), app.resolve(PDF_CAPABILITY)]) {
      const active = pdfWindowWorkload(service, { maxCalls: 3 }),
        check = active.validate(operation);
      assert.throws(() => active.validate('unknown'));
      const first = await active.workload[operation]();
      for (const changed of [
        { pages: 2 },
        { encrypted: true },
        { signed: true },
        { title: 'wrong' },
        { author: 'wrong' },
        { extra: true },
      ])
        assert.throws(() => check({ ...first, ...changed }));
      check(first);
      check(await active.workload[operation]());
      check(await active.workload[operation]());
      await assert.rejects(active.workload[operation]());
      const result = await active.complete([{ operation, helperCalls: 2, warmupHelperCalls: 1 }]);
      assert.equal(result.actualInspectOperations, 3);
      assert.equal(result.checkedInspectionReports, 3);
      assert.equal(result.inspectedPages, 3);
      assert.equal(result.consumedInputBytes, 3 * pdfInspectDescriptor.bytes);
      assert.equal(result.inputSha256, pdfInspectDescriptor.sha256);
      assert.equal(result.independentPdfLibPages, 1);
      assert.equal(result.independentPdfJsPages, 1);
      assert.equal(result.independentTextVerified, true);
      assert.equal(result.inputUnchanged, true);
      assert.equal(result.retainedReportsAfterCompletion, 0);
      assert.ok(result.reportBytes > 0 && result.reportBytes <= 3 * 2048);
      assert.match(result.reportSha256, /^[a-f0-9]{64}$/);
      await assert.rejects(active.workload[operation]());
      await assert.rejects(active.complete([]));
    }
  } finally {
    await app.stop();
  }
});

test('PDF windows refuse unverified reports and invalid finite capacities', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => pdfWindowWorkload(nativePdf(), { maxCalls }));
  const active = pdfWindowWorkload({ inspect: () => pdfInspectExpected });
  active.validate(operation);
  await active.workload[operation]();
  await active.workload[operation]();
  await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
});

test('PDF input mutation refuses completion and clears the owned bytes on failure', async () => {
  let captured;
  const active = pdfWindowWorkload({
      inspect(input) {
        captured = input;
        input[0] = 0;
        return pdfInspectExpected;
      },
    }),
    check = active.validate(operation);
  check(await active.workload[operation]());
  check(await active.workload[operation]());
  await assert.rejects(active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
  assert.ok(captured.length > 0 && captured.every((byte) => byte === 0));
});
