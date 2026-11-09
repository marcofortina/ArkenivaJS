// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { codesFixture } from './codes-workload.mjs';
import { codesPngFixture, codesPngDescriptor } from './codes-fixture.mjs';

export const codesWindowOperations = Object.freeze(['fixed-qr-png-decode']);

/** Consume each decoded result without retaining a growing output corpus. */
export function codesWindowWorkload(service, fixture = codesFixture) {
  const input = codesPngFixture(),
    before = Buffer.from(input);
  let calls = 0,
    validated = 0,
    completed = false;
  return {
    workload: {
      async 'fixed-qr-png-decode'() {
        assert.equal(completed, false);
        calls++;
        return service.decode(input, { maxPixels: 262144 });
      },
    },
    validate(operation) {
      assert.equal(operation, codesWindowOperations[0]);
      return (value) => {
        assert.equal(completed, false);
        assert.deepEqual(value, [{ text: fixture.qr, symbology: 'QR' }]);
        validated++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0];
        assert.equal(record.operation, codesWindowOperations[0]);
        const expected = record.helperCalls + record.warmupHelperCalls;
        assert.ok(Number.isSafeInteger(expected) && expected > 0);
        assert.equal(calls, expected);
        assert.equal(validated, expected);
        assert.deepEqual(input, before);
        return {
          actualDecodeCalls: calls,
          independentlyCheckedResults: validated,
          fixedDecodeInputUnchanged: true,
          inputBytesPerCall: input.byteLength,
          pixelsPerCall: codesPngDescriptor.width * codesPngDescriptor.height,
          inputSha256: codesPngDescriptor.sha256,
          retainedDecodedResultsAfterCompletion: 0,
        };
      } finally {
        input.fill(0);
        before.fill(0);
      }
    },
  };
}
