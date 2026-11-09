// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { kafkaObserverMeasurements } from '../kafka-observer-measurements.mjs';

const markers = ['private-zero', 'private-one', 'private-two', 'private-three'];
function prepared() {
  const observation = kafkaObserverMeasurements(markers, 4);
  let next = 9007199254741000n;
  for (const marker of markers)
    for (let index = 0; index < 4; index++) observation.committed(marker, 1, String(next++), index);
  return {
    observation,
    topic: [
      { partition: 1, low: '0', high: String(next + 7n) },
      { partition: 0, low: '0', high: '0' },
    ],
    group: [
      { partition: 1, offset: String(next) },
      { partition: 0, offset: '-1001' },
    ],
  };
}

test('Kafka observer samples distinguish native commit calls, exact broker positions and non-atomic lag', () => {
  const { observation, topic, group } = prepared();
  const result = observation.complete(topic, group);
  assert.equal(result.releaseGate, false);
  assert.equal(result.publicConsumerPerformanceClaim, false);
  assert.equal(result.commitCalls.scope, 'independent-native-observer-manual-commit-call');
  assert.equal(result.commitCalls.includesInitialVerificationAndWarmup, true);
  assert.deepEqual(
    result.commitCalls.profiles.map((row) => row.mode),
    ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'],
  );
  for (const row of result.commitCalls.profiles) {
    assert.equal(row.completedCommitCalls, 4);
    assert.deepEqual(row.rawLatencyMs, [0, 1, 2, 3]);
    assert.deepEqual(row.latencyMs, { p50: 1.5, p95: 2.8499999999999996, p99: 2.9699999999999998 });
  }
  assert.equal(result.lag.atomicSnapshot, false);
  assert.equal(result.lag.unit, 'records');
  assert.deepEqual(result.lag.observedPartitions, [{ partition: 1, records: 7 }]);
  assert.equal(result.lag.unobservedPartitionCount, 1);
  assert.doesNotMatch(JSON.stringify(result), /private-zero|900719925474/);
  assert.throws(() => observation.complete(topic, group));
  assert.throws(() => observation.committed(markers[0], 1, '9007199254741017', 1));
});

test('Kafka observer samples cannot omit, fabricate, round or silently accept a missing broker commit', () => {
  for (const mutate of [
    (f) => {
      f.group[0].error = { code: 29 };
    },
    (f) => {
      f.topic[0].error = { code: 29 };
    },
    (f) => {
      f.group = [];
    },
    (f) => {
      f.topic = [];
    },
    (f) => {
      f.group[0].offset = '9007199254741015';
    },
    (f) => {
      f.group[0].offset = '9007199254741017';
    },
    (f) => {
      f.group[0].offset = Number(9007199254741016n);
    },
    (f) => {
      f.group[0].offset = '-1001';
    },
    (f) => {
      f.topic[0].high = '0';
    },
    (f) => {
      f.topic[0].high = '9223372036854775808';
    },
    (f) => {
      f.topic.push(f.topic[0]);
    },
    (f) => {
      f.group.push(f.group[0]);
    },
    (f) => {
      f.group[0].partition = 2;
    },
  ]) {
    const f = prepared();
    mutate(f);
    assert.throws(() => f.observation.complete(f.topic, f.group));
  }
  const empty = kafkaObserverMeasurements(markers, 4);
  assert.throws(() => empty.complete([{ partition: 0, low: '0', high: '0' }], []));
});

test('Kafka observer capture enforces finite counts, monotonic offsets and actual successful call durations', () => {
  for (const count of [0, 3, 4804, Infinity, 4.5])
    assert.throws(() => kafkaObserverMeasurements(markers, count));
  assert.throws(() => kafkaObserverMeasurements(['one', 'one', 'two', 'three'], 4));
  for (const [marker, partition, offset, duration] of [
    ['foreign', 0, '0', 1],
    [markers[0], -1, '0', 1],
    [markers[0], 0, '-1', 1],
    [markers[0], 0, '9223372036854775807', 1],
    [markers[0], 0, '0', -1],
    [markers[0], 0, '0', Infinity],
    [markers[0], 0, '0', NaN],
  ])
    assert.throws(() =>
      kafkaObserverMeasurements(markers, 4).committed(marker, partition, offset, duration),
    );
  const observation = kafkaObserverMeasurements(markers, 4);
  observation.committed(markers[0], 0, '0', 0);
  assert.throws(() => observation.committed(markers[1], 0, '0', 1));
  for (let index = 1; index < 4; index++) observation.committed(markers[0], 0, String(index), 1);
  assert.throws(() => observation.committed(markers[0], 0, '4', 1));
});
