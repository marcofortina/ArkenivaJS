// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { managedService } from '../../packages/messaging-kafka/dist/service.js';
import { managedProducer } from '../../packages/messaging-kafka/dist/producer.js';
import { settings } from '../../packages/messaging-kafka/dist/settings.js';

function configuration() {
  assert.equal(process.env.ARKENIVA_KAFKA_DISPOSABLE, '1');
  const broker = process.env.ARKENIVA_KAFKA_BROKER;
  assert.match(broker ?? '', /^127\.0\.0\.1:[0-9]{1,5}$/);
  return settings({
    clusters: [
      {
        name: 'owned',
        brokers: [broker],
        clientId: 'owned-boundary-' + randomUUID(),
        topics: ['orders.created'],
        maxBufferedMessages: 8,
        maxMessageBytes: 262144,
        acks: 'all',
        idempotentProducer: true,
      },
    ],
  });
}

test('Kafka lifecycle and cluster admission reject work before initialization and after closure', async () => {
  let ready = false;
  const owner = managedService(configuration(), new AbortController().signal, () => ready, 'test');
  const service = owner.service;
  const publication = { cluster: 'owned', topic: 'orders.created', value: 'owned' };
  const subscription = {
    cluster: 'owned',
    topics: ['orders.created'],
    groupId: 'owned-boundary',
    offsetReset: 'earliest',
  };
  const aborted = AbortSignal.abort();
  try {
    await assert.rejects(service.publish(publication), { code: 'EK_LIFECYCLE_STATE' });
    await assert.rejects(service.health('owned'), { code: 'EK_LIFECYCLE_STATE' });
    assert.throws(() => service.native('owned'), { code: 'EK_LIFECYCLE_STATE' });
    await assert.rejects(
      service.consume(subscription, async () => {}),
      { code: 'EK_LIFECYCLE_STATE' },
    );
    await assert.rejects(service.publish(publication, { signal: aborted }), { code: 'EK_ABORTED' });
    await assert.rejects(service.health('owned', { signal: aborted }), { code: 'EK_ABORTED' });
    await assert.rejects(
      service.consume(subscription, async () => {}, { signal: aborted }),
      { code: 'EK_ABORTED' },
    );
    await assert.rejects(service.close({ signal: aborted }), { code: 'EK_ABORTED' });
    ready = true;
    await assert.rejects(service.publish({ ...publication, cluster: 'unknown' }), {
      code: 'EK_KAFKA_CONFIG',
    });
    await assert.rejects(service.health('unknown'), { code: 'EK_KAFKA_CONFIG' });
    assert.throws(() => service.native('unknown'), { code: 'EK_KAFKA_CONFIG' });
    await assert.rejects(
      service.consume({ ...subscription, cluster: 'unknown' }, async () => {}),
      { code: 'EK_KAFKA_CONFIG' },
    );
    for (const handler of [null, {}, new Proxy(async () => {}, {})]) {
      await assert.rejects(service.consume(subscription, handler), { code: 'EK_KAFKA_CONFIG' });
    }
  } finally {
    await owner.close();
  }
  await owner.close();
  await assert.rejects(service.publish(publication), { code: 'EK_RESOURCE_CLOSED' });
  await assert.rejects(service.health('owned'), { code: 'EK_RESOURCE_CLOSED' });
  assert.throws(() => service.native('owned'), { code: 'EK_RESOURCE_CLOSED' });
  await assert.rejects(
    service.consume(subscription, async () => {}),
    { code: 'EK_RESOURCE_CLOSED' },
  );
});

test(
  'Kafka rejects malformed native acknowledgements without claiming rollback or leaking driver errors',
  { timeout: 30000 },
  async () => {
    const owner = managedProducer(
      configuration(),
      new AbortController().signal,
      () => true,
      'test',
    );
    const publication = {
      cluster: 'owned',
      topic: 'orders.created',
      value: Buffer.from('owned-boundary'),
      key: new Uint8Array([0, 255]),
      headers: {
        plain: 'owned',
        absent: null,
        bytes: new Uint8Array([128]),
        repeated: ['owned', null],
      },
    };
    const uncertain = (error) => {
      assert.equal(error.code, 'EK_KAFKA_PUBLISH');
      assert.equal(error.details?.outcome, 'unknown');
      assert.ok(!JSON.stringify(error).includes('private-driver-detail'));
      return true;
    };
    try {
      await owner.init();
      const writer = owner.service.native('owned');
      const send = writer.send.bind(writer);
      let deliveries = 0;
      for (const alter of [
        () => [],
        (rows) => [...rows, ...rows],
        (rows) => [{ ...rows[0], errorCode: 1 }],
        (rows) => [{ ...rows[0], topicName: 'unapproved' }],
        (rows) => [{ ...rows[0], baseOffset: '-1' }],
        (rows) => [{ ...rows[0], partition: -1 }],
        (rows) => [{ ...rows[0], partition: 0.5 }],
      ]) {
        writer.send = async (request) => {
          const rows = await send(request);
          deliveries++;
          return alter(rows);
        };
        await assert.rejects(owner.service.publish(publication), uncertain);
      }
      assert.equal(deliveries, 7);
      writer.send = async () => {
        throw new Error('private-driver-detail');
      };
      await assert.rejects(owner.service.publish(publication), uncertain);
      writer.send = send;
      assert.equal((await owner.service.publish(publication)).status, 'acknowledged');
    } finally {
      await owner.close();
    }
  },
);

test(
  'Kafka health fails closed on invalid metadata and retains admission until canceled work settles',
  { timeout: 30000 },
  async () => {
    const owner = managedProducer(
      configuration(),
      new AbortController().signal,
      () => true,
      'test',
    );
    let release = () => {};
    try {
      await owner.init();
      const administrator = owner.connections.get('owned').admin();
      const fetch = administrator.fetchTopicMetadata.bind(administrator);
      for (const metadata of [
        [],
        [{ name: 'unapproved', partitions: [{}] }],
        [{ name: 'orders.created', partitions: [] }],
      ]) {
        administrator.fetchTopicMetadata = async () => metadata;
        assert.equal((await owner.service.health('owned')).available, false);
      }
      administrator.fetchTopicMetadata = async () => {
        throw new Error('private-driver-detail');
      };
      const unavailable = await owner.service.health('owned');
      assert.equal(unavailable.available, false);
      assert.ok(!JSON.stringify(unavailable).includes('private-driver-detail'));
      let entered;
      const started = new Promise((resolve) => {
        entered = resolve;
      });
      const held = new Promise((resolve) => {
        release = resolve;
      });
      administrator.fetchTopicMetadata = async (request) => {
        const metadata = await fetch(request);
        entered();
        await held;
        return metadata;
      };
      const controller = new AbortController();
      const pending = owner.service.health('owned', { signal: controller.signal });
      const rejection = assert.rejects(pending, { code: 'EK_ABORTED' });
      await started;
      await assert.rejects(owner.service.health('owned'), { code: 'EK_KAFKA_CONNECT' });
      controller.abort();
      await rejection;
      await assert.rejects(owner.service.health('owned'), { code: 'EK_KAFKA_CONNECT' });
      release();
      await setImmediate();
      administrator.fetchTopicMetadata = fetch;
      assert.equal((await owner.service.health('owned')).available, true);
    } finally {
      release();
      await owner.close();
    }
  },
);
