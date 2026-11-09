// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createKafkaWindowObserver } from '../kafka-window-observer.mjs';

const markers = ['owned-zero', 'owned-one', 'owned-two', 'owned-three'];
const row = (offset) => ({ partition: 1, offset: String(offset) });
function verify(observer, marker) {
  const rows = [row(9007199254741000n), row(9007199254741001n), row(9007199254741002n)];
  for (const value of rows) observer.observe(marker, value);
  assert.equal(observer.verificationReady(marker), true);
  observer.confirmVerification(marker, rows);
}

test('Kafka window observers match long exact offsets while bounding retained receipts', () => {
  const observer = createKafkaWindowObserver(markers, 150);
  for (const marker of markers) {
    verify(observer, marker);
    for (let index = 0; index < 150; index++) {
      const value = row(9007199254741003n + BigInt(index));
      observer.observe(marker, value);
      assert.equal(observer.pending(marker), true);
      assert.throws(() => observer.index(marker), /owns admission/);
      observer.preflight(marker, [value]);
      observer.confirm(marker, [value]);
      assert.equal(observer.pending(marker), false);
      assert.throws(() => observer.preflight(marker, [value]));
    }
    assert.throws(() => observer.index(marker));
  }
  const summary = observer.complete();
  assert.equal(summary.actualObservedRecords, 612);
  assert.equal(summary.matchedProfileReceipts, 4);
  assert.equal(summary.matchedSamplingProfiles, 4);
  assert.equal(summary.retainedReceiptRowsAfterCompletion, 0);
  assert.ok(summary.maximumRetainedReceiptRows <= 12);
});

test('Kafka observer confirmation refuses replays, foreign partitions and fabricated receipt fields', () => {
  const observer = createKafkaWindowObserver(markers, 1);
  verify(observer, markers[0]);
  assert.throws(() => observer.confirmVerification(markers[0], []));
  const actual = row(9007199254741003n);
  observer.observe(markers[0], actual);
  for (const value of [
    row(9007199254741002n),
    { ...actual, partition: 0 },
    { ...actual, offset: '9223372036854775808' },
    { ...actual, offset: '-1' },
    { ...actual, offset: 42 },
    { ...actual, extra: 'unapproved' },
  ]) {
    assert.throws(() => observer.confirm(markers[0], [value]));
    assert.equal(observer.pending(markers[0]), true);
  }
  observer.confirm(markers[0], [actual]);
  assert.throws(() => observer.confirm(markers[0], [actual]));
  assert.throws(() => observer.complete());
});

test('Kafka observer guards reject executable receipt objects without invoking their hooks', () => {
  const observer = createKafkaWindowObserver(markers, 1);
  let invoked = 0;
  for (const value of [
    Object.defineProperty({ partition: 1 }, 'offset', {
      get() {
        invoked++;
        return '1';
      },
    }),
    new Proxy(row(1), {
      ownKeys() {
        invoked++;
        throw new Error('The trap must not run');
      },
    }),
    [],
    null,
    { partition: 0.5, offset: '1' },
    { partition: 1024, offset: '1' },
  ])
    assert.throws(() => observer.observe(markers[0], value));
  assert.equal(invoked, 0);
  assert.equal(observer.index(markers[0]), 0);
  assert.equal(observer.owns('foreign'), false);
  assert.throws(() => observer.observe('foreign', row(1)));
});

test('Kafka observer configuration and startup cannot silently waive corpus verification', () => {
  for (const limit of [0, 4801, 1.5, NaN, Infinity])
    assert.throws(() => createKafkaWindowObserver(markers, limit));
  assert.throws(() =>
    createKafkaWindowObserver([markers[0], markers[0], markers[1], markers[2]], 1),
  );
  const observer = createKafkaWindowObserver(markers, 1);
  assert.throws(() => observer.confirm(markers[0], [row(1)]));
  observer.observe(markers[0], row(1));
  observer.observe(markers[0], row(2));
  observer.observe(markers[0], row(3));
  assert.throws(() => observer.observe(markers[0], row(4)));
  assert.throws(() => observer.confirmVerification(markers[0], [row(1), row(2), row(4)]));
  observer.confirmVerification(markers[0], [row(1), row(2), row(3)]);
  assert.throws(() => observer.observe(markers[0], row(3)));
});
