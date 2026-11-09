// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import sharp from 'sharp';
import { codesFixture, codesOperations, nativeCodes } from './codes-workload.mjs';
import { codesPngFixture, codesPngDescriptor } from './codes-fixture.mjs';

export const codesWindowOperations = codesOperations;

/** Check each actual codec result without retaining a growing output corpus. */
export function codesWindowWorkload(service, fixture = codesFixture) {
  const input = codesPngFixture(),
    before = Buffer.from(input);
  const independent = nativeCodes();
  let selected,
    outputBytes = 0,
    outputPixels = 0,
    width,
    height,
    calls = 0,
    validated = 0,
    completed = false;
  const capture = async (operation, action) => {
    assert.equal(completed, false);
    assert.equal(selected, operation);
    calls++;
    return action();
  };
  return {
    workload: {
      'qr-png-encode': () =>
        capture('qr-png-encode', () =>
          service.generateQr(fixture.qr, { format: 'png', widthPixels: 256, errorCorrection: 'M' }),
        ),
      'code128-png-encode': () =>
        capture('code128-png-encode', () =>
          service.generateBarcode(fixture.code128, 'CODE128', { format: 'png', widthPixels: 512 }),
        ),
      'ean13-png-encode': () =>
        capture('ean13-png-encode', () =>
          service.generateBarcode(fixture.ean13, 'EAN13', { format: 'png', widthPixels: 512 }),
        ),
      'fixed-qr-png-decode': () =>
        capture('fixed-qr-png-decode', () => service.decode(input, { maxPixels: 262144 })),
    },
    validate(operation) {
      assert.ok(codesWindowOperations.includes(operation));
      assert.ok(selected === undefined || selected === operation);
      selected = operation;
      return async (value) => {
        assert.equal(completed, false);
        assert.ok(validated < calls);
        if (operation === 'fixed-qr-png-decode')
          assert.deepEqual(value, [{ text: fixture.qr, symbology: 'QR' }]);
        else {
          assert.ok(
            value instanceof Uint8Array && value.byteLength > 8 && value.byteLength <= 65536,
          );
          assert.deepEqual([...value.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
          const image = Buffer.from(value),
            metadata = await sharp(image, { limitInputPixels: 262144 }).metadata(),
            index = codesWindowOperations.indexOf(operation),
            symbology = ['QR', 'CODE128', 'EAN13'][index],
            text = [fixture.qr, fixture.code128, fixture.ean13][index];
          assert.equal(metadata.format, 'png');
          assert.ok(
            Number.isSafeInteger(metadata.width) &&
              metadata.width > 0 &&
              metadata.width <= (index === 0 ? 256 : 512),
          );
          assert.ok(
            Number.isSafeInteger(metadata.height) &&
              metadata.height > 0 &&
              metadata.width * metadata.height <= 262144,
          );
          if (width === undefined) {
            width = metadata.width;
            height = metadata.height;
          }
          assert.equal(metadata.width, width);
          assert.equal(metadata.height, height);
          assert.deepEqual(await independent.decode(image), [{ text, symbology }]);
          outputBytes += image.length;
          outputPixels += metadata.width * metadata.height;
        }
        validated++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0];
        assert.equal(record.operation, selected);
        const expected = record.helperCalls + record.warmupHelperCalls;
        assert.ok(Number.isSafeInteger(expected) && expected > 0);
        assert.equal(calls, expected);
        assert.equal(validated, expected);
        assert.deepEqual(input, before);
        const decoding = selected === 'fixed-qr-png-decode';
        return {
          actualDecodeCalls: selected === 'fixed-qr-png-decode' ? calls : 0,
          actualEncodeCalls: selected === 'fixed-qr-png-decode' ? 0 : calls,
          independentlyCheckedResults: validated,
          observedEncodedBytes: outputBytes,
          observedEncodedPixels: outputPixels,
          ...(width === undefined ? {} : { observedWidth: width, observedHeight: height }),
          fixedDecodeInputUnchanged: true,
          ...(decoding
            ? {
                inputBytesPerCall: input.byteLength,
                pixelsPerCall: codesPngDescriptor.width * codesPngDescriptor.height,
                inputSha256: codesPngDescriptor.sha256,
              }
            : {
                inputUtf8BytesPerCall: Buffer.byteLength(
                  [fixture.qr, fixture.code128, fixture.ean13][
                    codesWindowOperations.indexOf(selected)
                  ],
                ),
                pixelsPerCall: width * height,
              }),
          retainedDecodedResultsAfterCompletion: 0,
          retainedEncodedOutputsAfterCompletion: 0,
        };
      } finally {
        input.fill(0);
        before.fill(0);
      }
    },
  };
}
