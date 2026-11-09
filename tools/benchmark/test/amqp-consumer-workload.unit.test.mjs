// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import { createAmqpConsumerWorkload } from '../amqp-consumer-workload.mjs';

const fixture = {
  marker: 'private-unit-body',
  tenantHint: 'untrusted-unit-hint',
  consumerMessagePrefix: 'private-unit-message',
  exchange: 'fixture.exchange',
  serviceQueue: 'fixture.service',
  nativeQueue: 'fixture.native',
};
function provider() {
  let handler,
    retired = false,
    closed = false,
    publications = 0,
    fault;
  const errors = [];
  const producer = new EventEmitter(),
    probe = new EventEmitter();
  const counters = { acks: 0, nacks: 0, deliveries: 0 };
  const delivery = (body, headers, properties, redelivered) => ({
    messageId: properties.messageId,
    exchange: fixture.exchange,
    routingKey: 'service',
    redelivered,
    body: fault === 'body' ? Buffer.from('corrupt') : Buffer.from(body),
    headers: { ...headers },
    ...(fault === 'tenant' ? { verifiedTenant: { tenantId: 'forged' } } : {}),
    async ack() {
      if (fault === 'ack') throw new Error('Injected local ack failure');
      counters.acks++;
    },
    async nack(options) {
      assert.equal(options.requeue, true);
      if (fault === 'nack') throw new Error('Injected local nack failure');
      counters.nacks++;
      globalThis.queueMicrotask(() => dispatch(body, headers, properties, true));
    },
  });
  const dispatch = (body, headers, properties, redelivered = false) => {
    counters.deliveries++;
    void handler(delivery(body, headers, properties, redelivered)).catch((error) =>
      errors.push(error),
    );
  };
  producer.publish = (exchange, route, body, properties, callback) => {
    publications++;
    assert.equal(exchange, fixture.exchange);
    assert.equal(route, 'service');
    assert.equal(properties.mandatory, true);
    assert.equal(properties.persistent, false);
    if (fault === 'confirm') {
      globalThis.queueMicrotask(() => callback(new Error('Injected uncertain confirm')));
      return true;
    }
    if (fault === 'return') producer.emit('return', { properties });
    globalThis.queueMicrotask(() => dispatch(body, properties.headers, properties));
    globalThis.queueMicrotask(() => callback());
    return true;
  };
  probe.get = async () => (fault === 'remaining' ? { content: Buffer.from('remaining') } : false);
  probe.checkQueue = async () => ({ messageCount: 0, consumerCount: retired ? 0 : 1 });
  const connection = {
    createConfirmChannel: async () => producer,
    createChannel: async () => probe,
    async close() {
      closed = true;
    },
  };
  const service = {
    async subscribe(settings, action) {
      assert.equal(settings.prefetch, 1);
      assert.equal(settings.failurePolicy, 'reject');
      handler = action;
      return {
        async close() {
          if (fault === 'retire') throw new Error('Injected consumer retirement failure');
          retired = true;
        },
      };
    },
    async close() {
      retired = true;
    },
  };
  return {
    service,
    connect: async () => connection,
    producer,
    probe,
    counters,
    errors,
    counts: () => ({ publications, retired, closed }),
    setFault: (value) => {
      fault = value;
    },
  };
}

test('AMQP consumers bind each confirmed injection to local settlement and actual nack redelivery', async () => {
  for (const operation of ['consumeAck', 'consumeNackRequeue']) {
    const f = provider(),
      active = await createAmqpConsumerWorkload(f.service, fixture, f.connect);
    for (let index = 0; index < 2; index++) {
      const result = await active.workload[operation]();
      await assert.rejects(active.workload[operation](), /owns admission/);
      assert.throws(() => active.validate(operation)({ ...result }));
      active.validate(operation)(result);
    }
    assert.throws(() => active.validate('unknown'));
    const nacks = operation === 'consumeAck' ? 1 : 3;
    const result = await active.complete(
      [{ operation, helperCalls: 2, warmupHelperCalls: 0 }],
      true,
    );
    assert.equal(result.nativeConfirmedPublications, 5);
    assert.equal(result.actualHandledDeliveries, 5 + nacks);
    assert.equal(result.localAckSubmissions, 5);
    assert.equal(result.localNackSubmissions, nacks);
    assert.equal(result.actualRedeliveries, nacks);
    assert.equal(result.observedHandlerBodyBytes, (5 + nacks) * 1024);
    assert.equal(result.retainedPendingRowsAfterCompletion, 0);
    assert.equal(result.acknowledgmentScope, 'local-submission-and-final-queue-observation');
    assert.equal(result.brokerAckReceiptOrBusinessCommitmentClaim, false);
    assert.doesNotMatch(JSON.stringify(result), /private-unit|untrusted-unit|fixture\./);
    await active.close();
    assert.equal(f.counts().closed, true);
    assert.equal(f.errors.length, 0);
  }
});

test('AMQP consumer uncertainty and invalid wire observations cannot trigger publication replay', async () => {
  for (const fault of ['body', 'tenant', 'ack', 'confirm', 'return', 'nack']) {
    const f = provider(),
      active = await createAmqpConsumerWorkload(f.service, fixture, f.connect);
    f.setFault(fault);
    const operation = fault === 'nack' ? 'consumeNackRequeue' : 'consumeAck';
    await assert.rejects(active.workload[operation]());
    await assert.rejects(active.workload[operation]());
    await assert.rejects(active.complete([], true));
    assert.equal(f.counts().publications, 4);
    await active.close();
    assert.equal(f.counts().closed, true);
  }
});

test('AMQP consumers refuse completion while a result or retirement observation remains unverified', async () => {
  for (const fault of ['remaining', 'retire', 'channel']) {
    const f = provider(),
      active = await createAmqpConsumerWorkload(f.service, fixture, f.connect);
    const result = await active.workload.consumeAck();
    active.validate('consumeAck')(result);
    f.setFault(fault);
    if (fault === 'channel')
      f.probe.emit('error', new Error('Injected independent observer failure'));
    await assert.rejects(
      active.complete([{ operation: 'consumeAck', helperCalls: 1, warmupHelperCalls: 0 }], true),
    );
    await active.close().catch(() => undefined);
    assert.equal(f.counts().closed, true);
  }
  const f = provider(),
    active = await createAmqpConsumerWorkload(f.service, fixture, f.connect);
  await active.workload.consumeAck();
  await assert.rejects(
    active.complete([{ operation: 'consumeAck', helperCalls: 1, warmupHelperCalls: 0 }], true),
  );
  await active.close();
});
