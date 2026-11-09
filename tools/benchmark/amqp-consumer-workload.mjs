// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { connectAmqp } from './amqp-workload.mjs';

export const amqpConsumerOperations = Object.freeze(['consumeAck', 'consumeNackRequeue']);

/** Compare the real upstream consumer with explicit manual local settlement. */
export async function nativeAmqpConsumer(fixture) {
  const connection = await connectAmqp(fixture);
  let fault, subscription, closing;
  return {
    assertHealthy() {
      if (fault) throw fault;
    },
    async subscribe(config, handler) {
      assert.equal(subscription, undefined);
      assert.equal(config.queue, fixture.serviceQueue);
      assert.equal(config.prefetch, 1);
      const channel = await connection.createChannel();
      channel.on('error', (error) => {
        fault = error;
      });
      const tasks = new Set();
      let consumer, closed;
      subscription = {
        close: () =>
          (closed ??= (async () => {
            try {
              if (consumer) await channel.cancel(consumer.consumerTag);
              await Promise.allSettled([...tasks]);
            } finally {
              await channel.close();
            }
            if (fault) throw fault;
          })()),
      };
      try {
        await channel.prefetch(1);
        consumer = await channel.consume(
          config.queue,
          (message) => {
            const task = Promise.resolve()
              .then(async () => {
                assert.ok(message);
                await handler({
                  messageId: message.properties.messageId,
                  exchange: message.fields.exchange,
                  routingKey: message.fields.routingKey,
                  redelivered: message.fields.redelivered,
                  body: message.content,
                  headers: message.properties.headers ?? {},
                  ack: async () => channel.ack(message),
                  nack: async (options) => channel.nack(message, false, options.requeue),
                });
              })
              .catch((error) => {
                fault = error;
              })
              .finally(() => tasks.delete(task));
            tasks.add(task);
          },
          { noAck: false },
        );
        return subscription;
      } catch (error) {
        await subscription.close();
        throw error;
      }
    },
    close: () =>
      (closing ??= (async () => {
        try {
          await subscription?.close();
        } finally {
          await connection.close();
        }
        if (fault) throw fault;
      })()),
  };
}

/** Keep a publication owned through actual delivery and manual ack or redelivery. */
export async function createAmqpConsumerWorkload(service, fixture, connect = connectAmqp) {
  const observer = await connect(fixture);
  let producer, probe, subscription, pending, closing;
  let failed = false,
    completed = false,
    closed = false,
    faults = 0;
  let submitted = 0,
    confirmed = 0,
    handled = 0,
    acks = 0,
    nacks = 0,
    redelivered = 0,
    validated = 0;
  const returned = new Set(),
    counts = { consumeAck: 0, consumeNackRequeue: 0 };
  const body = Buffer.alloc(1024, 173);
  Buffer.from(fixture.marker).copy(body);
  const healthy = () => {
    assert.equal(
      failed || completed || closed,
      false,
      'The AMQP consumer workload is closed or failed',
    );
    assert.equal(faults, 0, 'The independent AMQP injection or observation channel failed');
    service.assertHealthy?.();
  };
  const close = () =>
    (closing ??= (async () => {
      closed = true;
      try {
        await subscription?.close();
      } finally {
        try {
          await service.close();
        } finally {
          try {
            await observer.close();
          } finally {
            pending = undefined;
            body.fill(0);
          }
          assert.equal(faults, 0, 'The independent AMQP connection failed during retirement');
        }
      }
    })());
  try {
    producer = await observer.createConfirmChannel();
    probe = await observer.createChannel();
    for (const channel of [producer, probe])
      channel.on('error', () => {
        faults++;
      });
    producer.on('return', (message) => returned.add(message.properties.messageId));
    subscription = await service.subscribe(
      {
        connection: 'events',
        queue: fixture.serviceQueue,
        prefetch: 1,
        maxMessageBytes: 65536,
        failurePolicy: 'reject',
      },
      async (message) => {
        try {
          healthy();
          assert.ok(pending);
          assert.equal(message.messageId, pending.messageId);
          assert.equal(message.exchange, fixture.exchange);
          assert.equal(message.routingKey, 'service');
          assert.deepEqual(Buffer.from(message.body), body);
          assert.deepEqual({ ...message.headers }, pending.headers);
          assert.equal(message.verifiedTenant, undefined);
          pending.deliveries++;
          handled++;
          if (pending.operation === 'consumeNackRequeue' && pending.deliveries === 1) {
            assert.equal(message.redelivered, false);
            pending.nackAttempted = true;
            await message.nack({ requeue: true });
            nacks++;
            pending.localNacks++;
          } else {
            assert.equal(pending.deliveries, pending.operation === 'consumeAck' ? 1 : 2);
            assert.equal(message.redelivered, pending.operation === 'consumeNackRequeue');
            if (message.redelivered) {
              assert.equal(pending.nackAttempted, true);
              redelivered++;
            }
            await message.ack();
            acks++;
            pending.localAcks++;
          }
          if (
            pending.localAcks === 1 &&
            pending.localNacks === (pending.operation === 'consumeAck' ? 0 : 1)
          )
            pending.resolve();
        } catch (error) {
          failed = true;
          pending?.reject(error);
          throw error;
        }
      },
    );
    const once = async (operation) => {
      healthy();
      assert.ok(amqpConsumerOperations.includes(operation));
      assert.equal(pending, undefined, 'The previous AMQP consumer result still owns admission');
      assert.ok(submitted < 4803, 'The AMQP consumer publication bound is exceeded');
      const sequence = ++submitted;
      pending = {
        operation,
        messageId: fixture.consumerMessagePrefix + '.' + sequence,
        headers: { note: fixture.marker, sequence, enabled: true, tenant_id: fixture.tenantHint },
        deliveries: 0,
        localAcks: 0,
        localNacks: 0,
        nackAttempted: false,
      };
      const observed = new Promise((resolve, reject) => {
        pending.resolve = resolve;
        pending.reject = reject;
      });
      // Handler errors remain observable even when they precede the publisher confirm.
      void observed.catch(() => undefined);
      let timer;
      try {
        const deadline = new Promise((_resolve, reject) => {
          timer = setTimeout(
            () => reject(new Error('The actual AMQP consumer settlement exceeded its deadline')),
            10000,
          );
        });
        await Promise.race([
          Promise.all([
            new Promise((resolve, reject) =>
              producer.publish(
                fixture.exchange,
                'service',
                Buffer.from(body),
                {
                  messageId: pending.messageId,
                  mandatory: true,
                  persistent: false,
                  headers: { ...pending.headers },
                },
                (error) => (error ? reject(error) : resolve()),
              ),
            ),
            observed,
          ]),
          deadline,
        ]);
        healthy();
        assert.equal(returned.size, 0);
        confirmed++;
        assert.equal(pending.deliveries, operation === 'consumeAck' ? 1 : 2);
        assert.equal(pending.localAcks, 1);
        assert.equal(pending.localNacks, operation === 'consumeAck' ? 0 : 1);
        pending.result = Object.freeze({
          sequence,
          operation,
          handledDeliveries: pending.deliveries,
          localAckSubmissions: 1,
          localNackSubmissions: pending.localNacks,
        });
        return pending.result;
      } catch (error) {
        failed = true;
        throw error;
      } finally {
        clearTimeout(timer);
      }
    };
    const validate = (operation) => {
      assert.ok(amqpConsumerOperations.includes(operation));
      return (result) => {
        healthy();
        assert.ok(pending);
        assert.equal(pending.operation, operation);
        assert.equal(result, pending.result);
        counts[operation]++;
        validated++;
        pending = undefined;
      };
    };
    for (const operation of ['consumeAck', 'consumeNackRequeue', 'consumeAck'])
      validate(operation)(await once(operation));
    return {
      workload: Object.fromEntries(
        amqpConsumerOperations.map((operation) => [operation, () => once(operation)]),
      ),
      validate,
      async complete(records, measured) {
        healthy();
        assert.equal(pending, undefined);
        completed = true;
        assert.equal(records.length, measured ? 1 : 0);
        const sampled = measured ? records[0].helperCalls : 0,
          warmup = measured ? records[0].warmupHelperCalls : 0;
        if (measured) assert.ok(amqpConsumerOperations.includes(records[0].operation));
        assert.ok(
          Number.isSafeInteger(sampled) &&
            sampled >= 0 &&
            Number.isSafeInteger(warmup) &&
            warmup >= 0,
        );
        const expected = 3 + sampled + warmup;
        assert.equal(
          counts.consumeAck,
          2 + (measured && records[0].operation === 'consumeAck' ? sampled + warmup : 0),
        );
        assert.equal(
          counts.consumeNackRequeue,
          1 + (measured && records[0].operation === 'consumeNackRequeue' ? sampled + warmup : 0),
        );
        assert.equal(submitted, expected);
        assert.equal(confirmed, expected);
        assert.equal(validated, expected);
        assert.equal(acks, expected);
        assert.equal(nacks, counts.consumeNackRequeue);
        assert.equal(redelivered, nacks);
        assert.equal(handled, expected + nacks);
        await subscription.close();
        await service.close();
        assert.equal(failed, false);
        assert.equal(faults, 0);
        service.assertHealthy?.();
        assert.equal(await probe.get(fixture.serviceQueue, { noAck: false }), false);
        for (const queue of [fixture.serviceQueue, fixture.nativeQueue]) {
          const state = await probe.checkQueue(queue);
          assert.equal(state.messageCount, 0);
          assert.equal(state.consumerCount, 0);
        }
        return {
          verificationPublications: 3,
          sampledPublications: sampled,
          warmupPublications: warmup,
          nativeConfirmedPublications: confirmed,
          actualHandledDeliveries: handled,
          localAckSubmissions: acks,
          localNackSubmissions: nacks,
          actualRedeliveries: redelivered,
          observedHandlerBodyBytes: handled * 1024,
          retainedPendingRowsAfterCompletion: 0,
          ownedQueuesObservedEmptyAfterConsumerRetirement: true,
          acknowledgmentScope: 'local-submission-and-final-queue-observation',
          brokerAckReceiptOrBusinessCommitmentClaim: false,
        };
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
