// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { quantile } from './http-analysis.mjs';

const modes = ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'];
function offset(value) {
  assert.ok(typeof value === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(value));
  const result = BigInt(value);
  assert.ok(result <= 9223372036854775807n);
  return result;
}

/** Record bounded observer calls separately from publisher latency and private offsets. */
export function kafkaObserverMeasurements(markers, recordsPerProfile) {
  assert.ok(Array.isArray(markers) && markers.length === 4 && new Set(markers).size === 4);
  assert.ok(markers.every((value) => typeof value === 'string' && value.length > 0));
  assert.ok(
    Number.isSafeInteger(recordsPerProfile) && recordsPerProfile >= 4 && recordsPerProfile <= 4803,
  );
  const samples = new Map(markers.map((marker) => [marker, []]));
  const positions = new Map();
  let completed = false;
  return Object.freeze({
    committed(marker, partition, recordOffset, elapsedMs) {
      assert.equal(completed, false);
      const values = samples.get(marker);
      assert.ok(values && values.length < recordsPerProfile);
      assert.ok(Number.isSafeInteger(partition) && partition >= 0 && partition <= 1023);
      assert.ok(Number.isFinite(elapsedMs) && elapsedMs >= 0);
      const next = offset(recordOffset) + 1n;
      assert.ok(next <= 9223372036854775807n);
      const previous = positions.get(partition);
      assert.ok(previous === undefined || next > previous);
      values.push(elapsedMs);
      positions.set(partition, next);
    },
    complete(topicOffsets, committedOffsets) {
      assert.equal(completed, false);
      completed = true;
      for (const values of samples.values()) assert.equal(values.length, recordsPerProfile);
      assert.ok(
        Array.isArray(topicOffsets) && topicOffsets.length > 0 && topicOffsets.length <= 1024,
      );
      assert.ok(Array.isArray(committedOffsets) && committedOffsets.length <= 1024);
      const partitions = new Set();
      for (const row of topicOffsets) {
        assert.ok(
          Number.isSafeInteger(row.partition) && row.partition >= 0 && row.partition <= 1023,
        );
        assert.ok(!partitions.has(row.partition));
        assert.ok(row.error == null);
        partitions.add(row.partition);
        assert.ok(offset(row.low) <= offset(row.high));
      }
      const committedPartitions = new Set();
      for (const row of committedOffsets) {
        assert.ok(
          Number.isSafeInteger(row.partition) && row.partition >= 0 && row.partition <= 1023,
        );
        assert.ok(!committedPartitions.has(row.partition));
        assert.ok(row.error == null);
        committedPartitions.add(row.partition);
      }
      const lag = [];
      for (const [partition, expected] of positions) {
        const high = topicOffsets.find((row) => row.partition === partition);
        const committed = committedOffsets.find((row) => row.partition === partition);
        assert.ok(high && committed, 'The broker offset snapshot is incomplete');
        assert.equal(
          offset(committed.offset),
          expected,
          'The broker commit does not match the observer',
        );
        const difference = offset(high.high) - expected;
        assert.ok(difference >= 0n && difference <= BigInt(Number.MAX_SAFE_INTEGER));
        lag.push({ partition, records: Number(difference) });
      }
      const profiles = markers.map((marker, index) => {
        const values = samples.get(marker);
        return {
          mode: modes[index],
          completedCommitCalls: values.length,
          rawLatencyMs: [...values],
          latencyMs: {
            p50: quantile(values, 0.5),
            p95: quantile(values, 0.95),
            p99: quantile(values, 0.99),
          },
        };
      });
      samples.clear();
      positions.clear();
      return {
        commitCalls: {
          scope: 'independent-native-observer-manual-commit-call',
          includesInitialVerificationAndWarmup: true,
          profiles,
        },
        lag: {
          scope: 'post-window-broker-high-watermark-minus-observer-group-commit',
          unit: 'records',
          atomicSnapshot: false,
          observedPartitions: lag,
          unobservedPartitionCount: topicOffsets.length - lag.length,
        },
        publicConsumerPerformanceClaim: false,
        releaseGate: false,
      };
    },
  });
}
