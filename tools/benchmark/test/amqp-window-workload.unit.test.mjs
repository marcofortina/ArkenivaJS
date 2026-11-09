// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAmqpWindowWorkload } from '../amqp-window-workload.mjs';

const fixture = {
  marker: 'owned-window-body',
  smokeMessagePrefix: 'owned-window-id',
  exchange: 'owned-exchange',
  nativeQueue: 'owned-native',
  serviceQueue: 'owned-service',
};

function peers(change = (message) => message) {
  const messages = [];
  const counts = { published: 0, read: 0, ack: 0, channelClosed: 0, observerClosed: 0, peak: 0 };
  const channel = {
    on() {},
    async get() {
      counts.read++;
      return messages.length ? change(messages.shift()) : false;
    },
    ack() {
      counts.ack++;
    },
    async checkQueue(name) {
      return { messageCount: name === fixture.nativeQueue ? messages.length : 0, consumerCount: 0 };
    },
    async close() {
      counts.channelClosed++;
    },
  };
  const service = {
    async publish(input) {
      counts.published++;
      messages.push({
        content: Buffer.from(input.body),
        fields: { exchange: input.exchange, routingKey: input.routingKey, redelivered: false },
        properties: { messageId: input.messageId, headers: { ...input.headers }, deliveryMode: 1 },
      });
      counts.peak = Math.max(counts.peak, messages.length);
      return { messageId: input.messageId, status: 'confirmed' };
    },
  };
  const connect = async () => ({
    async createChannel() {
      return channel;
    },
    async close() {
      counts.observerClosed++;
    },
  });
  return { service, connect, channel, counts, messages };
}

test('Checked AMQP windows exceed legacy queue-sized runs while retaining one unverified message', async () => {
  const f = peers(),
    active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
  try {
    assert.throws(() => active.validate('unknown'));
    const validate = active.validate('publishConfirmed');
    for (let index = 0; index < 150; index++) {
      const receipt = await active.workload.publishConfirmed();
      await assert.rejects(active.workload.publishConfirmed(), /owns admission/);
      await validate(receipt);
      assert.equal(f.messages.length, 0);
    }
    const result = await active.complete([
      { operation: 'publishConfirmed', helperCalls: 100, warmupHelperCalls: 50 },
    ]);
    assert.equal(result.confirmedPublications, 150);
    assert.equal(result.independentlyReadMessages, 150);
    assert.equal(result.independentlyReadBytes, 150 * 1024);
    assert.equal(result.retainedMessagesAfterCompletion, 0);
    assert.equal(result.ownedQueuesDrained, true);
    assert.equal(f.counts.peak, 1);
    assert.equal(f.counts.ack, 150);
    await assert.rejects(active.workload.publishConfirmed());
  } finally {
    await active.close();
  }
  assert.equal(f.counts.channelClosed, 1);
  assert.equal(f.counts.observerClosed, 1);
});

test('An AMQP result cannot be acknowledged before its publisher confirm settles', async () => {
  const f = peers();
  const publish = f.service.publish.bind(f.service);
  let release;
  const held = new Promise((done) => {
    release = done;
  });
  f.service.publish = async (request) => {
    const receipt = await publish(request);
    await held;
    return receipt;
  };
  const active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
  try {
    const publication = active.workload.publishConfirmed();
    const rejected = assert.rejects(publication);
    await assert.rejects(active.validate('publishConfirmed')(undefined));
    assert.equal(f.counts.read, 0);
    assert.equal(f.counts.ack, 0);
    release();
    await rejected;
  } finally {
    release();
    await active.close();
  }
});

test('AMQP completion rejects inconsistent counters and closes both observer resources on failure', async () => {
  const f = peers(),
    active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
  const check = active.validate('publishConfirmed');
  await check(await active.workload.publishConfirmed());
  await assert.rejects(
    active.complete([{ operation: 'publishConfirmed', helperCalls: 2, warmupHelperCalls: 0 }]),
  );
  await active.close();
  assert.equal(f.counts.channelClosed, 1);
  assert.equal(f.counts.observerClosed, 1);
  const broken = peers();
  broken.channel.close = async () => {
    throw new Error('The owned channel could not close');
  };
  const owned = await createAmqpWindowWorkload(broken.service, fixture, broken.connect);
  await assert.rejects(owned.close());
  assert.equal(broken.counts.observerClosed, 1);
  await assert.rejects(owned.close());
  assert.equal(broken.counts.observerClosed, 1);
});

test('Checked AMQP windows reject missing, duplicate or corrupted native messages without acknowledgment', async () => {
  for (const change of [
    () => false,
    (message) => ({ ...message, content: Buffer.from('wrong-body') }),
    (message) => ({ ...message, fields: { ...message.fields, redelivered: true } }),
    (message) => ({ ...message, properties: { ...message.properties, messageId: 'earlier-id' } }),
    (message) => ({ ...message, properties: { ...message.properties, headers: {} } }),
  ]) {
    const f = peers(change),
      active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
    try {
      const validate = active.validate('publishConfirmed');
      await assert.rejects(validate(await active.workload.publishConfirmed()));
      assert.equal(f.counts.ack, 0);
      await assert.rejects(active.workload.publishConfirmed());
      await assert.rejects(
        active.complete([{ operation: 'publishConfirmed', helperCalls: 1, warmupHelperCalls: 0 }]),
      );
      assert.equal(f.counts.published, 1);
    } finally {
      await active.close();
    }
  }
});

test('AMQP observer validation keeps admission until its physical read settles', async () => {
  const f = peers();
  let release, entered;
  const ready = new Promise((done) => {
    entered = done;
  });
  const held = new Promise((done) => {
    release = done;
  });
  const get = f.channel.get.bind(f.channel);
  f.channel.get = async () => {
    entered();
    await held;
    return get();
  };
  const active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
  try {
    const receipt = await active.workload.publishConfirmed();
    const validate = active.validate('publishConfirmed');
    const pending = validate(receipt);
    await ready;
    await assert.rejects(active.workload.publishConfirmed(), /owns admission/);
    await assert.rejects(validate(receipt), /owns admission/);
    assert.equal(f.counts.ack, 0);
    release();
    await pending;
    assert.equal(f.counts.ack, 1);
    await active.complete([
      { operation: 'publishConfirmed', helperCalls: 1, warmupHelperCalls: 0 },
    ]);
  } finally {
    release();
    await active.close();
  }
});

test('Unconfirmed AMQP publications and failed observer setup cannot produce a passing window', async () => {
  for (const status of ['unknown', 'unroutable']) {
    const f = peers();
    f.service.publish = async (request) => ({ messageId: request.messageId, status });
    const active = await createAmqpWindowWorkload(f.service, fixture, f.connect);
    try {
      await assert.rejects(active.workload.publishConfirmed());
      await assert.rejects(active.complete([]));
      assert.equal(f.counts.read, 0);
    } finally {
      await active.close();
    }
  }
  let closed = 0;
  await assert.rejects(
    createAmqpWindowWorkload({}, fixture, async () => ({
      async createChannel() {
        throw new Error('The owned observer channel failed');
      },
      async close() {
        closed++;
      },
    })),
  );
  assert.equal(closed, 1);
});
