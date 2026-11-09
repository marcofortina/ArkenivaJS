// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { kafkaValues, nativeKafkaClient } from './kafka-workload.mjs';

export const kafkaConsumerOperations = Object.freeze(['deliverAndCommit']);

/** Use the same native client with manual per-record commits and no business retry. */
export async function nativeKafkaConsumer(fixture) {
  fixture.topic = fixture.topics[0];
  fixture.marker = fixture.markers[0];
  fixture.groupId = fixture.groupIds[0];
  const client = await nativeKafkaClient(fixture, fixture.marker);
  let consumer, fault, closing;
  const close = () =>
    (closing ??= (async () => {
      await consumer?.disconnect();
      if (fault) throw fault;
    })());
  return {
    async consume(settings, handler) {
      assert.equal(consumer, undefined);
      assert.equal(settings.groupId, fixture.groupId);
      consumer = client.consumer({
        kafkaJS: {
          groupId: settings.groupId,
          fromBeginning: true,
          autoCommit: false,
          allowAutoTopicCreation: false,
        },
        'enable.auto.commit': false,
        'group.protocol': 'classic',
        'js.consumer.max.cache.messages': 8,
        'max.poll.interval.ms': 30000,
        'queued.min.messages': 1,
        'queued.max.messages.kbytes': 640,
        'fetch.message.max.bytes': 131072,
        'message.max.bytes': 131072,
        'fetch.max.bytes': 131072,
        'fetch.queue.backoff.ms': 10,
        'session.timeout.ms': 10000,
        'heartbeat.interval.ms': 3000,
      });
      await consumer.connect();
      await consumer.subscribe({ topics: settings.topics });
      await consumer.run({
        partitionsConsumedConcurrently: 1,
        eachMessage: async ({ topic, partition, message }) => {
          try {
            assert.equal(await handler({ ...message, topic, partition }), undefined);
            await consumer.commitOffsets([
              { topic, partition, offset: (BigInt(message.offset) + 1n).toString() },
            ]);
          } catch (error) {
            fault = error;
            throw error;
          }
        },
      });
      return { close };
    },
    assertHealthy() {
      if (fault) throw fault;
    },
    close,
  };
}

async function request(fixture, path, body) {
  const response = await globalThis.fetch(fixture.controlUrl + path, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(12000),
    headers: { authorization: 'Bearer ' + fixture.controlKey, 'content-type': 'application/json' },
    body: JSON.stringify({ marker: fixture.marker, ...body }),
  });
  assert.equal(
    response.status,
    200,
    'The independent Kafka consumer control refused the operation',
  );
  return response.json();
}

/** Measure native injection, real consumer handling and broker-visible commit together. */
export async function createKafkaConsumerWorkload(service, fixture) {
  assert.ok(fixture.markers.includes(fixture.marker));
  const maximum = fixture.recordsPerProfile;
  assert.ok(Number.isSafeInteger(maximum) && maximum >= 3 && maximum <= 4803);
  let pending,
    failed = false,
    completed = false,
    active = false;
  let submitted = 0,
    handled = 0,
    matched = 0,
    previous;
  const commitVisibilityMs = [];
  const healthy = () => {
    assert.equal(failed || completed, false, 'The Kafka consumer workload is failed or completed');
    service.assertHealthy?.();
  };
  const subscription = await service.consume(
    {
      cluster: 'owned',
      topics: [fixture.topic],
      groupId: fixture.groupId,
      offsetReset: 'earliest',
      maxInFlightPerPartition: 1,
      failurePolicy: 'stop',
    },
    async (record) => {
      if (!Buffer.from(record.key ?? []).equals(Buffer.from(fixture.marker))) return;
      try {
        healthy();
        assert.ok(
          pending && !pending.handled,
          'An unsolicited Kafka consumer record was delivered',
        );
        assert.equal(record.topic, fixture.topic);
        assert.ok(Number.isSafeInteger(record.partition) && record.partition >= 0);
        assert.ok(
          typeof record.offset === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(record.offset),
        );
        assert.ok(BigInt(record.offset) < 9223372036854775807n);
        assert.deepEqual(
          record.value === null ? null : Buffer.from(record.value),
          kafkaValues(fixture)[pending.index % 3],
        );
        assert.deepEqual(record.headers.duplicate, [
          Buffer.from('first'),
          Buffer.from([0, 255]),
          null,
          Buffer.alloc(0),
        ]);
        assert.deepEqual(Buffer.from(record.headers.tenant_id), Buffer.from(fixture.tenantHint));
        assert.deepEqual(Buffer.from(record.headers.constructor), Buffer.from('inert'));
        assert.deepEqual(Buffer.from(record.headers['__proto__']), Buffer.from('inert-prototype'));
        assert.equal(record.verifiedTenant, undefined);
        if (previous) {
          assert.equal(record.partition, previous.partition);
          assert.ok(BigInt(record.offset) > BigInt(previous.offset));
        }
        pending.observed = { partition: record.partition, offset: record.offset };
        pending.handlerReturnedAt = performance.now();
        pending.handled = true;
        handled++;
      } catch (error) {
        failed = true;
        throw error;
      }
    },
  );
  let closing;
  const close = () => (closing ??= subscription.close());
  const once = async () => {
    healthy();
    assert.equal(active, false, 'The previous Kafka consumer result still owns admission');
    assert.ok(submitted < maximum);
    active = true;
    pending = { index: submitted++, handled: false };
    try {
      const receipt = await request(fixture, '/publish', { index: pending.index });
      const deadline = performance.now() + 10000;
      while (!pending.handled) {
        healthy();
        assert.ok(
          performance.now() < deadline,
          'The actual Kafka consumer handler exceeded its deadline',
        );
        await delay(5);
      }
      assert.deepEqual(receipt, pending.observed);
      const visibility = await request(fixture, '/commit', { index: pending.index, receipt });
      assert.deepEqual(visibility, { committed: true });
      const duration = performance.now() - pending.handlerReturnedAt;
      assert.ok(Number.isFinite(duration) && duration >= 0);
      commitVisibilityMs.push(duration);
      previous = receipt;
      matched++;
      return receipt;
    } catch (error) {
      failed = true;
      throw error;
    }
  };
  const validate = (receipt) => {
    healthy();
    assert.ok(active && pending?.handled);
    assert.equal(receipt, previous);
    pending = undefined;
    active = false;
  };
  try {
    assert.deepEqual(await request(fixture, '/ready', {}), { ready: true });
    for (let index = 0; index < 3; index++) validate(await once());
  } catch (error) {
    await close();
    throw error;
  }
  return {
    workload: {
      async deliverAndCommit() {
        const row = await once();
        if (!fixture.checkedWindow) validate(row);
        return row;
      },
    },
    validate(operation) {
      assert.equal(operation, 'deliverAndCommit');
      return validate;
    },
    complete(records, measured) {
      healthy();
      completed = true;
      assert.equal(pending, undefined);
      assert.equal(active, false);
      assert.equal(records.length, measured ? 1 : 0);
      if (measured) assert.equal(records[0].operation, 'deliverAndCommit');
      const sampled = measured ? records[0].helperCalls : 0;
      const warmup = measured ? records[0].warmupHelperCalls : 0;
      assert.ok(
        Number.isSafeInteger(sampled) &&
          sampled >= 0 &&
          Number.isSafeInteger(warmup) &&
          warmup >= 0,
      );
      assert.equal(submitted, maximum);
      assert.equal(submitted, 3 + sampled + warmup);
      assert.equal(handled, submitted);
      assert.equal(matched, submitted);
      assert.equal(commitVisibilityMs.length, submitted);
      const rawLatencyMs = [...commitVisibilityMs];
      commitVisibilityMs.length = 0;
      previous = undefined;
      return {
        verificationRecords: 3,
        sampledRecords: sampled,
        warmupRecords: warmup,
        actualHandledRecords: handled,
        independentlyConfirmedCommits: matched,
        retainedPendingRowsAfterCompletion: 0,
        commitVisibility: {
          scope: 'handler-return-to-independent-broker-commit-observation',
          includesBridgeAndReadOnlyProbeLatency: true,
          rawLatencyMs,
        },
        receiptSemantics:
          'Observed group commit covers the handled record; no business transaction or end-to-end exactly-once claim',
      };
    },
    close,
  };
}
