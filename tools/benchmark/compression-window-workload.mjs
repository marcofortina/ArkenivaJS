// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  compressionSmallCorpus,
  compressionSmallOperation,
  payload,
} from './compression-workload.mjs';

export const compressionWindowOperations = Object.freeze([
  'gzip-validated-byte-stream',
  'gunzip-validated-byte-stream',
]);

/** Retain bounded numeric observations after each complete, independently checked stream. */
export function compressionWindowWorkload(service, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const corpus = compressionSmallCorpus(),
    timings = { firstInputMs: [], firstOutputByteMs: [], streamElapsedMs: [], validationMs: [] },
    totals = { inputBytes: 0, outputBytes: 0, compressedBytes: 0, uncompressedBytes: 0 };
  let selected,
    started = 0,
    checked = 0,
    completed = false;
  return {
    workload: Object.fromEntries(
      compressionWindowOperations.map((operation) => [
        operation,
        async () => {
          assert.equal(completed, false);
          assert.equal(selected, operation);
          assert.ok(started < maxCalls, 'The selected compression window capacity is exceeded');
          started++;
          return compressionSmallOperation(
            service,
            operation.startsWith('gzip-') ? 'gzip' : 'gunzip',
            corpus,
          );
        },
      ]),
    ),
    validate(operation) {
      assert.ok(compressionWindowOperations.includes(operation));
      assert.ok(selected === undefined || selected === operation);
      selected = operation;
      const encoding = operation.startsWith('gzip-');
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < started && checked < maxCalls);
        assert.equal(value.sourceRetired, true);
        assert.equal(value.inputBytes, encoding ? payload.length : corpus.encoded.length);
        assert.equal(value.uncompressedBytes, payload.length);
        assert.equal(value.compressedBytes, encoding ? value.outputBytes : corpus.encoded.length);
        assert.equal(value.outputBytes, encoding ? value.compressedBytes : payload.length);
        for (const key of Object.keys(totals))
          assert.ok(Number.isSafeInteger(value[key]) && value[key] > 0 && value[key] <= 65536);
        assert.equal(value.sourcePulls, Math.ceil(value.inputBytes / 128));
        assert.ok(
          Number.isSafeInteger(value.consumerPulls) &&
            value.consumerPulls >= 1 &&
            value.consumerPulls <= value.outputBytes,
        );
        for (const [key, maximum] of [
          ['observedMaxInputChunkBytes', 128],
          ['observedMaxOutputChunkBytes', 65536],
        ])
          assert.ok(Number.isSafeInteger(value[key]) && value[key] > 0 && value[key] <= maximum);
        assert.ok(Number.isFinite(value.streamElapsedMs) && value.streamElapsedMs > 0);
        for (const key of ['firstInputMs', 'firstOutputByteMs'])
          assert.ok(
            Number.isFinite(value[key]) && value[key] >= 0 && value[key] <= value.streamElapsedMs,
          );
        assert.ok(Number.isFinite(value.validationMs) && value.validationMs >= 0);
        assert.match(value.outputDigest, /^[a-f0-9]{64}$/);
        if (!encoding) assert.equal(value.outputDigest, corpus.plainDigest);
        assert.equal(value.compressionRatio, value.uncompressedBytes / value.compressedBytes);
        assert.equal(value.inputBytesPerSecond, (value.inputBytes * 1000) / value.streamElapsedMs);
        assert.equal(
          value.outputBytesPerSecond,
          (value.outputBytes * 1000) / value.streamElapsedMs,
        );
        checked++;
        for (const key of Object.keys(timings)) timings[key].push(value[key]);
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
        for (const count of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(started, expected);
        assert.equal(checked, expected);
        assert.equal(createHash('sha256').update(payload).digest('hex'), corpus.plainDigest);
        assert.equal(
          createHash('sha256').update(corpus.encoded).digest('hex'),
          corpus.encodedDigest,
        );
        assert.equal(totals.uncompressedBytes, expected * payload.length);
        return {
          actualCompletedStreams: checked,
          observedTotals: totals,
          uncompressedBytesPerCall: payload.length,
          inputUnchanged: true,
          everySourceRetired: true,
          retainedStreamPayloadsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
          ...Object.fromEntries(
            Object.entries(timings).map(([key, values]) => [
              key,
              {
                warmup: values.slice(0, record.warmupHelperCalls),
                steady: values.slice(record.warmupHelperCalls),
              },
            ]),
          ),
        };
      } finally {
        corpus.encoded.fill(0);
        for (const values of Object.values(timings)) values.length = 0;
      }
    },
  };
}
