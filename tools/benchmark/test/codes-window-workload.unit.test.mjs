// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApplication } from '@arkenivajs/core';
import { dataCodesPlugin, CODES_CAPABILITY } from '@arkenivajs/data-barcodes';
import { nativeCodes, codesSettings, codesFixture } from '../codes-workload.mjs';
import { codesWindowOperations, codesWindowWorkload } from '../codes-window-workload.mjs';

test(
  'Checked codecs consume every actual native/public result with independent image decoding',
  { timeout: 30000 },
  async () => {
    const app = await createApplication({
      service: { name: 'codes-window-test', version: '1.0.0', environment: 'test' },
      plugins: [dataCodesPlugin(codesSettings)],
    });
    try {
      await app.start();
      for (const service of [nativeCodes(), app.resolve(CODES_CAPABILITY)])
        for (const operation of codesWindowOperations) {
          const active = codesWindowWorkload(service),
            check = active.validate(operation);
          assert.throws(() => active.validate('unknown'));
          const first = await active.workload[operation]();
          await assert.rejects(check(undefined));
          await check(first);
          await check(await active.workload[operation]());
          const summary = active.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]);
          const decode = operation === 'fixed-qr-png-decode';
          assert.equal(summary.actualDecodeCalls, decode ? 2 : 0);
          assert.equal(summary.actualEncodeCalls, decode ? 0 : 2);
          assert.equal(summary.independentlyCheckedResults, 2);
          assert.equal(summary.fixedDecodeInputUnchanged, true);
          assert.equal(summary.retainedDecodedResultsAfterCompletion, 0);
          assert.equal(summary.retainedEncodedOutputsAfterCompletion, 0);
          if (!decode) {
            assert.ok(
              summary.observedEncodedBytes > 0 && summary.observedEncodedBytes <= 2 * 65536,
            );
            assert.equal(
              summary.observedEncodedPixels,
              2 * summary.observedWidth * summary.observedHeight,
            );
          }
          await assert.rejects(active.workload[operation]());
          assert.throws(() => active.complete([]));
        }
    } finally {
      await app.stop();
    }
  },
);

test('Codec completion refuses input mutation and unverified results', async () => {
  const mutated = codesWindowWorkload({
    decode(input) {
      input[0] ^= 1;
      return [{ text: codesFixture.qr, symbology: 'QR' }];
    },
  });
  const check = mutated.validate('fixed-qr-png-decode');
  await check(await mutated.workload['fixed-qr-png-decode']());
  assert.throws(() =>
    mutated.complete([{ operation: 'fixed-qr-png-decode', helperCalls: 1, warmupHelperCalls: 0 }]),
  );
  const unchecked = codesWindowWorkload({ decode: () => [] });
  unchecked.validate('fixed-qr-png-decode');
  await unchecked.workload['fixed-qr-png-decode']();
  assert.throws(() =>
    unchecked.complete([
      { operation: 'fixed-qr-png-decode', helperCalls: 1, warmupHelperCalls: 0 },
    ]),
  );
});

test('Independent encoded-image checks reject invalid bytes and correctly rendered wrong contents', async () => {
  const native = nativeCodes();
  for (const service of [
    { generateQr: async () => Buffer.from('invalid image bytes') },
    { generateQr: async (_text, options) => native.generateQr('wrong-encoded-content', options) },
  ]) {
    const active = codesWindowWorkload(service),
      check = active.validate('qr-png-encode');
    await assert.rejects(check(await active.workload['qr-png-encode']()));
    assert.throws(() =>
      active.complete([{ operation: 'qr-png-encode', helperCalls: 1, warmupHelperCalls: 0 }]),
    );
  }
});
