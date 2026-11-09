// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { csvSmallCorpus, csvSmallOperation } from './csv-workload.mjs';

export const csvWindowOperations = Object.freeze([
  'parse-stream-256-rows',
  'stringify-stream-256-rows',
]);

/** Keep only bounded numeric stream observations after complete, checked consumption. */
export function csvWindowWorkload(service, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const corpus = csvSmallCorpus(),
    firstOutputMs = [],
    firstDataByteMs = [],
    elapsedStreamMs = [];
  const totals = { rows: 0, encodedInputBytes: 0, encodedOutputBytes: 0, fieldUtf8Bytes: 0 };
  let selected,
    started = 0,
    checked = 0,
    completed = false;
  const work = (operation) => async () => {
    assert.equal(completed, false);
    assert.equal(selected, operation);
    assert.ok(started < maxCalls, 'The selected CSV window capacity is exceeded');
    started++;
    return csvSmallOperation(
      service,
      operation.startsWith('parse') ? 'parse' : 'stringify',
      corpus,
    );
  };
  return {
    workload: Object.fromEntries(
      csvWindowOperations.map((operation) => [operation, work(operation)]),
    ),
    validate(operation) {
      assert.ok(csvWindowOperations.includes(operation));
      assert.ok(selected === undefined || selected === operation);
      selected = operation;
      const parse = operation.startsWith('parse');
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < started && checked < maxCalls);
        assert.equal(value.rows, corpus.rows);
        assert.equal(value.fieldUtf8Bytes, corpus.fieldBytes);
        assert.equal(value.sourceRetired, true);
        assert.equal(value.encodedInputBytes, parse ? corpus.bytes.length : 0);
        assert.equal(value.encodedOutputBytes, parse ? 0 : corpus.bytes.length);
        assert.equal(value.digest, parse ? corpus.rowDigest : corpus.byteDigest);
        assert.equal(
          value.sourcePulls,
          parse ? Math.ceil(corpus.bytes.length / 1024) : corpus.rows,
        );
        assert.ok(Number.isSafeInteger(value.consumerPulls) && value.consumerPulls >= 1);
        if (parse) assert.equal(value.consumerPulls, corpus.rows);
        for (const name of ['firstInputMs', parse ? 'firstOutputRowMs' : 'firstOutputByteMs'])
          assert.ok(
            Number.isFinite(value[name]) && value[name] >= 0 && value[name] <= value.elapsedMs,
          );
        assert.ok(Number.isFinite(value.elapsedMs) && value.elapsedMs > 0);
        for (const [name, maximum] of [
          ['observedMaxInputChunkBytes', 1024],
          ['observedMaxOutputChunkBytes', 65536],
        ])
          assert.ok(
            Number.isSafeInteger(value[name]) && value[name] >= 0 && value[name] <= maximum,
          );
        if (!parse) {
          assert.ok(
            Number.isFinite(value.firstOutputDataByteMs) &&
              value.firstOutputDataByteMs >= value.firstOutputByteMs &&
              value.firstOutputDataByteMs <= value.elapsedMs,
          );
        }
        assert.equal(value.rowsPerSecond, (corpus.rows * 1000) / value.elapsedMs);
        assert.equal(value.encodedBytesPerSecond, (corpus.bytes.length * 1000) / value.elapsedMs);
        checked++;
        firstOutputMs.push(parse ? value.firstOutputRowMs : value.firstOutputByteMs);
        if (!parse) firstDataByteMs.push(value.firstOutputDataByteMs);
        elapsedStreamMs.push(value.elapsedMs);
        for (const key of Object.keys(totals)) totals[key] += value[key];
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          expected = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, selected);
        assert.ok(Number.isSafeInteger(record.helperCalls) && record.helperCalls > 0);
        assert.ok(Number.isSafeInteger(record.warmupHelperCalls) && record.warmupHelperCalls > 0);
        assert.ok(Number.isSafeInteger(expected) && expected > 0 && expected <= maxCalls);
        assert.equal(started, expected);
        assert.equal(checked, expected);
        assert.equal(createHash('sha256').update(corpus.bytes).digest('hex'), corpus.byteDigest);
        assert.equal(totals.rows, expected * corpus.rows);
        assert.equal(totals.fieldUtf8Bytes, expected * corpus.fieldBytes);
        const split = (values) => ({
          warmup: values.slice(0, record.warmupHelperCalls),
          steady: values.slice(record.warmupHelperCalls),
        });
        return {
          actualCompletedStreams: checked,
          observedTotals: totals,
          corpusRowsPerCall: corpus.rows,
          encodedBytesPerCall: corpus.bytes.length,
          inputUnchanged: true,
          everySourceRetired: true,
          retainedStreamPayloadsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
          firstOutputKind: selected.startsWith('parse') ? 'row' : 'byte',
          firstOutputMs: split(firstOutputMs),
          elapsedStreamMs: split(elapsedStreamMs),
          firstDataByteMs: selected.startsWith('parse') ? null : split(firstDataByteMs),
        };
      } finally {
        corpus.bytes.fill(0);
        firstOutputMs.length = 0;
        firstDataByteMs.length = 0;
        elapsedStreamMs.length = 0;
      }
    },
  };
}
