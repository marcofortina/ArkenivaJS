// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataCodesPlugin, CODES_CAPABILITY } from '@arkenivajs/data-barcodes';
import { nativeCodes, codesSettings, codesFixture } from '../codes-workload.mjs';
import { codesWindowWorkload } from '../codes-window-workload.mjs';

test(
  'Checked fixed PNG decoding consumes each actual native and public result',
  { timeout: 30000 },
  async () => {
    const app = await createApplication({
      service: { name: 'codes-window-test', version: '1.0.0', environment: 'test' },
      plugins: [dataCodesPlugin(codesSettings)],
    });
    try {
      await app.start();
      for (const service of [nativeCodes(), app.resolve(CODES_CAPABILITY)]) {
        const active = codesWindowWorkload(service),
          check = active.validate('fixed-qr-png-decode');
        assert.throws(() => active.validate('unknown'));
        for (const invalid of [undefined, [], [{ text: 'wrong', symbology: 'QR' }]])
          assert.throws(() => check(invalid));
        for (let index = 0; index < 4; index++)
          check(await active.workload['fixed-qr-png-decode']());
        const summary = active.complete([
          { operation: 'fixed-qr-png-decode', helperCalls: 3, warmupHelperCalls: 1 },
        ]);
        assert.equal(summary.actualDecodeCalls, 4);
        assert.equal(summary.independentlyCheckedResults, 4);
        assert.equal(summary.fixedDecodeInputUnchanged, true);
        assert.equal(summary.retainedDecodedResultsAfterCompletion, 0);
        await assert.rejects(active.workload['fixed-qr-png-decode']());
        assert.throws(() => active.complete([]));
      }
    } finally {
      await app.stop();
    }
  },
);

test('Decode completion refuses mutated input and incomplete result checks', async () => {
  const mutated = codesWindowWorkload({
    decode(input) {
      input[0] ^= 1;
      return [{ text: codesFixture.qr, symbology: 'QR' }];
    },
  });
  mutated.validate('fixed-qr-png-decode')(await mutated.workload['fixed-qr-png-decode']());
  assert.throws(() =>
    mutated.complete([{ operation: 'fixed-qr-png-decode', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
  const unchecked = codesWindowWorkload({ decode: () => [] });
  await unchecked.workload['fixed-qr-png-decode']();
  assert.throws(() =>
    unchecked.complete([
      { operation: 'fixed-qr-png-decode', helperCalls: 1, warmupHelperCalls: 0 },
    ]),
  );
});
