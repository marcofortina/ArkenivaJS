// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createKafkaWindowObserver } from '../kafka-window-observer.mjs';
import { verifyKafka, kafkaWindowWorkload, kafkaValues } from '../kafka-workload.mjs';

const fixture = (marker) => ({
  topic: 'orders.created',
  marker,
  payload: 'owned-window-payload',
  tenantHint: 'untrusted-window-hint',
  observerUrl: 'http://127.0.0.1:1',
  observerKey: 'unit-only',
});
function producer(marker, observe = () => {}) {
  let offset = 9007199254741000n;
  const requests = [];
  return {
    requests,
    async publish(request) {
      requests.push(request);
      const receipt = {
        topic: request.topic,
        messageId: request.messageId,
        status: 'acknowledged',
        partition: 1,
        offset: String(offset++),
      };
      observe(marker, { partition: receipt.partition, offset: receipt.offset });
      return receipt;
    },
  };
}

test('Kafka windows reconcile every exact broker offset with one independently matched observation', async (t) => {
  const markers = ['profile-zero', 'profile-one', 'profile-two', 'profile-three'];
  const observer = createKafkaWindowObserver(markers, 150);
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    const value = JSON.parse(options.body);
    if (value.phase === 'verification') observer.confirmVerification(value.marker, value.receipts);
    else {
      assert.equal(value.phase, 'window');
      observer.confirm(value.marker, value.receipts);
    }
    return new globalThis.Response('');
  });
  for (const marker of markers) {
    const config = fixture(marker),
      service = producer(marker, observer.observe.bind(observer));
    await verifyKafka(service, config);
    const active = kafkaWindowWorkload(service, config),
      validate = active.validate('publishReceipt');
    assert.throws(() => active.validate('unknown'));
    for (let index = 0; index < 150; index++) {
      const receipt = await active.workload.publishReceipt();
      await assert.rejects(active.workload.publishReceipt(), /owns admission/);
      await validate(receipt);
    }
    const result = active.complete([
      { operation: 'publishReceipt', helperCalls: 100, warmupHelperCalls: 50 },
    ]);
    assert.equal(result.sampledBrokerAcknowledgments, 100);
    assert.equal(result.warmupBrokerAcknowledgments, 50);
    assert.equal(result.independentConsumerReceiptMatches, 150);
    assert.equal(
      result.sampledValueBytes + result.warmupValueBytes,
      50 * kafkaValues(config)[0].byteLength,
    );
    assert.equal(result.retainedReceiptsAfterCompletion, 0);
    await assert.rejects(active.workload.publishReceipt());
    assert.equal(service.requests.length, 153);
  }
  assert.equal(observer.complete().actualObservedRecords, 612);
});

test('Kafka window admission remains owned while independent confirmation is pending', async (t) => {
  let release, entered;
  const held = new Promise((done) => {
    release = done;
  });
  const ready = new Promise((done) => {
    entered = done;
  });
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    if (JSON.parse(options.body).phase === 'window') {
      entered();
      await held;
    }
    return new globalThis.Response('');
  });
  const config = fixture('held-profile'),
    service = producer(config.marker);
  await verifyKafka(service, config);
  const active = kafkaWindowWorkload(service, config),
    validate = active.validate('publishReceipt');
  const receipt = await active.workload.publishReceipt(),
    pending = validate(receipt);
  try {
    await ready;
    await assert.rejects(active.workload.publishReceipt(), /owns admission/);
    await assert.rejects(validate(receipt), /owns admission/);
    assert.equal(service.requests.length, 4);
  } finally {
    release();
  }
  await pending;
  assert.equal(
    active.complete([{ operation: 'publishReceipt', helperCalls: 1, warmupHelperCalls: 0 }])
      .independentConsumerReceiptMatches,
    1,
  );
});

test('Kafka window observer refusal cannot cause replay or a passing completion', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',
    async (_url, options) =>
      new globalThis.Response('', {
        status: JSON.parse(options.body).phase === 'window' ? 400 : 200,
      }),
  );
  const config = fixture('refused-profile'),
    service = producer(config.marker);
  await verifyKafka(service, config);
  const active = kafkaWindowWorkload(service, config);
  await assert.rejects(active.validate('publishReceipt')(await active.workload.publishReceipt()));
  await assert.rejects(active.workload.publishReceipt());
  assert.throws(() => active.complete([]));
  assert.equal(service.requests.length, 4);
});

test('Kafka windows reject malformed and uncertain publisher receipts before observer confirmation', async (t) => {
  let confirmations = 0;
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    if (JSON.parse(options.body).phase === 'window') confirmations++;
    return new globalThis.Response('');
  });
  for (const override of [
    { status: 'unknown' },
    { partition: 0 },
    { offset: '-1' },
    { offset: Number(9007199254741003n) },
    { offset: '9223372036854775808' },
    { topic: 'foreign' },
  ]) {
    const config = fixture('malformed-profile'),
      service = producer(config.marker);
    await verifyKafka(service, config);
    const publish = service.publish.bind(service);
    service.publish = async (request) => ({ ...(await publish(request)), ...override });
    const active = kafkaWindowWorkload(service, config);
    await assert.rejects(active.workload.publishReceipt());
    await assert.rejects(active.workload.publishReceipt());
    assert.throws(() => active.complete([]));
    assert.equal(service.requests.length, 4);
  }
  assert.equal(confirmations, 0);
});
