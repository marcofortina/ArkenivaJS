// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { checkedXlsxRead } from './xlsx-workload.mjs';
import { xlsxFixtureBytes, xlsxFixtureSha256 } from './xlsx-fixture.mjs';

export const xlsxWindowOperations = Object.freeze(['readFiveRows']);

/** Consume each workbook completely and keep only bounded numeric observations. */
export function xlsxWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const input = Buffer.from(xlsxFixtureBytes),
    firstRowMs = [],
    elapsedReaderMs = [];
  let selected = false,
    calls = 0,
    checked = 0,
    completed = false;
  return {
    workload: {
      async readFiveRows() {
        assert.equal(completed, false);
        assert.equal(selected, true);
        assert.ok(calls < maxCalls, 'The selected XLSX window capacity is exceeded');
        calls++;
        return checkedXlsxRead(service, input, fixture, true);
      },
    },
    validate(operation) {
      assert.equal(operation, 'readFiveRows');
      selected = true;
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < calls);
        assert.equal(value.checkedSheets, 2);
        assert.equal(value.checkedRows, 5);
        assert.equal(value.sourceTraversals, 1);
        assert.equal(value.inputBytes, input.length);
        assert.equal(value.sourceRetired, true);
        assert.equal(value.readerClosed, true);
        assert.ok(Number.isFinite(value.firstRowMs) && value.firstRowMs >= 0);
        assert.ok(
          Number.isFinite(value.elapsedMs) &&
            value.elapsedMs > 0 &&
            value.firstRowMs <= value.elapsedMs,
        );
        assert.equal(value.rowsPerSecond, 5000 / value.elapsedMs);
        checked++;
        firstRowMs.push(value.firstRowMs);
        elapsedReaderMs.push(value.elapsedMs);
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          expected = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, 'readFiveRows');
        for (const count of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(calls, expected);
        assert.equal(checked, expected);
        assert.equal(createHash('sha256').update(input).digest('hex'), xlsxFixtureSha256);
        const split = (values) => ({
          warmup: values.slice(0, record.warmupHelperCalls),
          steady: values.slice(record.warmupHelperCalls),
        });
        return {
          actualCheckedReads: checked,
          actualCheckedRows: checked * 5,
          actualCheckedSheets: checked * 2,
          inputBytesPerRead: input.length,
          fixedInputSha256: xlsxFixtureSha256,
          inputUnchanged: true,
          everySourceRetired: true,
          everyReaderClosed: true,
          retainedWorkbookResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
          firstRowMs: split(firstRowMs),
          elapsedReaderMs: split(elapsedReaderMs),
        };
      } finally {
        input.fill(0);
        firstRowMs.length = elapsedReaderMs.length = 0;
      }
    },
  };
}
