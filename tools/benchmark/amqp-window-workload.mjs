// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { connectAmqp } from './amqp-workload.mjs';

export const amqpWindowOperations = Object.freeze(['publishConfirmed']);

/** Read each confirmed publication independently before admitting the next offer. */
export async function createAmqpWindowWorkload(service, fixture, connect = connectAmqp) {
  const observer = await connect(fixture);
  let channel;
  try {
    channel = await observer.createChannel();
  } catch (error) {
    await observer.close();
    throw error;
  }
  let failures = 0,
    submitted = 0,
    confirmed = 0,
    checked = 0,
    bytes = 0;
  let pending,
    closing,
    completed = false,
    closed = false,
    failed = false,
    checking = false;
  channel.on('error', () => {
    failures++;
  });
  const body = Buffer.alloc(1024, 173);
  Buffer.from(fixture.marker).copy(body);
  const close = () => {
    closed = true;
    return (closing ??= (async () => {
      try {
        await channel.close();
      } finally {
        try {
          await observer.close();
        } finally {
          pending = undefined;
          body.fill(0);
        }
      }
    })());
  };
  const healthy = () => {
    assert.equal(closed || completed || failed, false, 'The AMQP window is closed or failed');
    assert.equal(failures, 0, 'The independent AMQP observer failed');
  };
  return {
    workload: {
      async publishConfirmed() {
        healthy();
        assert.equal(pending, undefined, 'The previous AMQP result still owns admission');
        assert.ok(submitted < 4800, 'The AMQP window publication bound is exceeded');
        const sequence = ++submitted;
        pending = {
          messageId: fixture.smokeMessagePrefix + '.' + sequence,
          headers: { note: fixture.marker, sequence, enabled: true },
        };
        try {
          const receipt = await service.publish({
            connection: 'events',
            exchange: fixture.exchange,
            routingKey: 'native',
            messageId: pending.messageId,
            body: Buffer.from(body),
            headers: { ...pending.headers },
            mandatory: true,
            persistent: false,
          });
          healthy();
          assert.equal(receipt.messageId, pending.messageId);
          assert.equal(receipt.status, 'confirmed');
          pending.receipt = receipt;
          confirmed++;
          return receipt;
        } catch (error) {
          failed = true;
          throw error;
        }
      },
    },
    validate(operation) {
      assert.equal(operation, 'publishConfirmed');
      return async (receipt) => {
        healthy();
        assert.equal(checking, false, 'The AMQP result check still owns admission');
        checking = true;
        try {
          assert.ok(pending);
          assert.equal(confirmed, checked + 1);
          assert.ok(pending.receipt);
          assert.equal(receipt, pending.receipt);
          const message = await channel.get(fixture.nativeQueue, { noAck: false });
          assert.ok(message, 'A confirmed AMQP window message was absent');
          assert.equal(message.properties.messageId, pending.messageId);
          assert.equal(message.fields.exchange, fixture.exchange);
          assert.equal(message.fields.routingKey, 'native');
          assert.equal(message.fields.redelivered, false);
          assert.equal(message.properties.deliveryMode, 1);
          assert.deepEqual(message.content, body);
          assert.deepEqual({ ...message.properties.headers }, pending.headers);
          assert.equal(failures, 0, 'The independent AMQP observer failed');
          channel.ack(message);
          checked++;
          bytes += message.content.length;
          pending = undefined;
        } catch (error) {
          failed = true;
          throw error;
        } finally {
          checking = false;
        }
      };
    },
    async complete(records) {
      healthy();
      completed = true;
      try {
        assert.equal(pending, undefined);
        assert.equal(records.length, 1);
        const record = records[0];
        assert.equal(record.operation, 'publishConfirmed');
        const expected = record.helperCalls + record.warmupHelperCalls;
        assert.ok(Number.isSafeInteger(expected) && expected > 0 && expected <= 4800);
        assert.equal(submitted, expected);
        assert.equal(confirmed, expected);
        assert.equal(checked, expected);
        assert.equal(bytes, expected * 1024);
        assert.equal(await channel.get(fixture.nativeQueue, { noAck: false }), false);
        for (const queue of [fixture.serviceQueue, fixture.nativeQueue]) {
          const state = await channel.checkQueue(queue);
          assert.equal(state.messageCount, 0);
          assert.equal(state.consumerCount, 0);
        }
        assert.equal(failures, 0, 'The independent AMQP observer failed');
        return {
          workloadPublications: submitted,
          confirmedPublications: confirmed,
          independentlyReadMessages: checked,
          independentlyReadBytes: bytes,
          retainedMessagesAfterCompletion: 0,
          ownedQueuesDrained: true,
          acknowledgmentScope: 'local-submission-and-final-queue-observation',
        };
      } finally {
        await close();
      }
    },
    close,
  };
}
