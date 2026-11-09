// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createKafkaConsumerControl } from '../kafka-consumer-control.mjs';
const markers = ['first', 'second', 'third', 'fourth'];

test('Kafka consumer control binds each native injection to one exact receipt and broker-visible group commit', async () => {
  const control = createKafkaConsumerControl(markers, 3);
  for (const marker of markers) {
    control.ready(marker);
    for (let index = 0; index < 3; index++) {
      const row = { partition: 1, offset: String(9007199254741000n + BigInt(index)) };
      assert.deepEqual(await control.publish(marker, index, async () => row), row);
      await assert.rejects(
        control.publish(marker, index, async () => assert.fail('Duplicate injection')),
      );
      await assert.rejects(
        control.confirm(marker, index, { ...row, offset: '9007199254741999' }, async () =>
          assert.fail('Forged probe'),
        ),
      );
      assert.deepEqual(
        await control.confirm(marker, index, row, async (partition, next) => {
          assert.equal(partition, 1);
          assert.equal(BigInt(next), BigInt(row.offset) + 1n);
          return String(BigInt(next) + 5n);
        }),
        { committed: true },
      );
      await assert.rejects(
        control.confirm(marker, index, row, async () => assert.fail('Replayed confirmation')),
      );
    }
  }
  assert.deepEqual(control.complete(), {
    actualNativePublications: 12,
    independentlyObservedGroupCommits: 12,
    everCommittedConsumerGroups: 4,
    retainedPendingRows: 0,
    releaseGate: false,
  });
});

test('Kafka consumer control retains uncertain publication ownership and cannot waive a failed commit observation', async () => {
  for (const outcome of ['send', 'probe', 'old', 'rounded']) {
    const control = createKafkaConsumerControl(markers, 3);
    control.ready(markers[0]);
    const row = { partition: 0, offset: '9007199254741000' };
    let sends = 0;
    const send = async () => {
      sends++;
      if (outcome === 'send') throw new Error('Injected uncertain publication');
      return row;
    };
    if (outcome === 'send') await assert.rejects(control.publish(markers[0], 0, send));
    else {
      await control.publish(markers[0], 0, send);
      await assert.rejects(
        control.confirm(markers[0], 0, row, async () => {
          if (outcome === 'probe') throw new Error('Injected unavailable broker observation');
          return outcome === 'old' ? row.offset : Number(9007199254741001n);
        }),
      );
    }
    await assert.rejects(control.publish(markers[0], 0, send));
    assert.equal(sends, 1);
    assert.throws(() => control.complete());
  }
});

test('Kafka consumer control rejects foreign profiles, malformed offsets and incomplete campaigns', async () => {
  for (const count of [0, 2, 4804, 3.5])
    assert.throws(() => createKafkaConsumerControl(markers, count));
  const control = createKafkaConsumerControl(markers, 3);
  assert.throws(() => control.ready('foreign'));
  await assert.rejects(
    control.publish(markers[0], 0, async () => assert.fail('Unregistered consumer')),
  );
  control.ready(markers[0]);
  assert.throws(() => control.ready(markers[0]));
  for (const index of [-1, 1, 0.5])
    await assert.rejects(
      control.publish(markers[0], index, async () => assert.fail('Invalid index')),
    );
  assert.throws(() => control.complete());
  for (const row of [
    { partition: 0, offset: '-1' },
    { partition: 0, offset: '9223372036854775807' },
    { partition: 0, offset: '01' },
    { partition: 1024, offset: '0' },
  ]) {
    const selected = createKafkaConsumerControl(markers, 3);
    selected.ready(markers[0]);
    await assert.rejects(selected.publish(markers[0], 0, async () => row));
  }
});
