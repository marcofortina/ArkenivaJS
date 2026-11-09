// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createKafkaWindowObserver } from './kafka-window-observer.mjs';
import { kafkaObserverMeasurements } from './kafka-observer-measurements.mjs';
import {
  kafkaConnection,
  nativeKafkaClient,
  kafkaValues,
  waitKafka,
  kafkaIterations,
  kafkaWarmupIterations,
} from './kafka-workload.mjs';

/** A separate native consumer verifies actual wire bytes and offsets before acknowledging each profile. */
export async function startKafkaFixture(measure = false, windowPlan) {
  assert.equal(typeof measure, 'boolean');
  if (windowPlan) {
    assert.equal(measure, true);
    assert.equal(windowPlan.operation, 'publishReceipt');
    assert.equal(windowPlan.batchSize, 1);
    assert.ok(
      Number.isSafeInteger(windowPlan.rate) && windowPlan.rate >= 1 && windowPlan.rate <= 20,
    );
    assert.ok(
      [
        [1, 2],
        [60, 180],
      ].some(
        ([warmup, steady]) =>
          windowPlan.warmupSeconds === warmup && windowPlan.steadySeconds === steady,
      ),
    );
  }
  assert.equal(process.env.ARKENIVA_KAFKA_DISPOSABLE, '1');
  assert.ok(process.env.ARKENIVA_KAFKA_SECRETS);
  const token = randomBytes(16).toString('hex');
  const fixture = {
    ...(windowPlan ? { checkedWindow: true } : {}),
    broker: '127.0.0.1:19094',
    topic: 'orders.created',
    caFile: join(process.env.ARKENIVA_KAFKA_SECRETS, 'ca.pem'),
    secretFile: join(process.env.ARKENIVA_KAFKA_SECRETS, 'fixture-allowed.json'),
    markers: Array.from({ length: 4 }, (_, index) => 'owned-kafka-' + token + '-' + index),
    payload: 'owned-kafka-private-payload',
    tenantHint: 'untrusted-kafka-' + token,
    observerKey: randomBytes(32).toString('base64url'),
  };
  kafkaConnection(fixture);
  const credential = JSON.parse(await readFile(fixture.secretFile, 'utf8')),
    privacyValues = [
      fixture.broker,
      fixture.topic,
      fixture.caFile,
      fixture.secretFile,
      ...fixture.markers,
      fixture.payload,
      fixture.tenantHint,
      fixture.observerKey,
      credential.username,
      credential.password,
      '127.0.0.1',
    ];
  const observed = new Map(fixture.markers.map((marker) => [marker, []])),
    confirmed = new Set(),
    sampledConfirmed = new Set(),
    tasks = new Set();
  const samplingRecords = windowPlan
      ? windowPlan.rate * (windowPlan.warmupSeconds + windowPlan.steadySeconds)
      : measure
        ? kafkaIterations + kafkaWarmupIterations
        : 0,
    recordsPerProfile = 3 + samplingRecords,
    observedKinds = { binary: 0, empty: 0, tombstone: 0 };
  const windowObserver = windowPlan
    ? createKafkaWindowObserver(fixture.markers, samplingRecords)
    : undefined;
  const windowMeasurements = windowPlan
    ? kafkaObserverMeasurements(fixture.markers, recordsPerProfile)
    : undefined;
  const groupId = 'owned-secure-compare-' + token;
  let observedValueBytes = 0;
  let consumer, bridge, fault, administrator;
  const close = async () => {
    if (bridge?.listening) {
      bridge.closeAllConnections();
      await new Promise((done) => bridge.close(done));
    }
    await Promise.allSettled([...tasks]);
    try {
      await consumer?.disconnect();
    } finally {
      await administrator?.disconnect();
    }
  };
  try {
    const client = await nativeKafkaClient(fixture, 'owned-observer-' + token);
    consumer = client.consumer({
      kafkaJS: {
        groupId,
        fromBeginning: true,
        autoCommit: false,
        allowAutoTopicCreation: false,
      },
      'enable.auto.commit': false,
      'group.protocol': 'classic',
      'js.consumer.max.cache.messages': 8,
      'session.timeout.ms': 10000,
      'heartbeat.interval.ms': 3000,
    });
    await consumer.connect();
    await consumer.subscribe({ topics: [fixture.topic] });
    await consumer.run({
      partitionsConsumedConcurrently: 1,
      eachMessage: async ({ topic, partition, message }) => {
        try {
          const rows = observed.get(message.key?.toString());
          if (!rows) return;
          assert.equal(topic, fixture.topic);
          const index = windowObserver ? windowObserver.index(message.key.toString()) : rows.length;
          assert.ok(index < recordsPerProfile);
          const expected = kafkaValues(fixture)[index % 3];
          assert.deepEqual(message.value, expected);
          assert.equal(Object.getPrototypeOf(message.headers), null);
          assert.deepEqual(message.headers.duplicate, [
            Buffer.from('first'),
            Buffer.from([0, 255]),
            null,
            Buffer.alloc(0),
          ]);
          assert.deepEqual(message.headers.tenant_id, Buffer.from(fixture.tenantHint));
          assert.deepEqual(message.headers.constructor, Buffer.from('inert'));
          assert.deepEqual(message.headers['__proto__'], Buffer.from('inert-prototype'));
          assert.ok(!Object.hasOwn(message, 'verifiedTenant'));
          assert.match(message.offset, /^(?:0|[1-9][0-9]*)$/);
          const commitStarted = windowMeasurements ? performance.now() : undefined;
          await consumer.commitOffsets([
            { topic, partition, offset: (BigInt(message.offset) + 1n).toString() },
          ]);
          if (windowMeasurements)
            windowMeasurements.committed(
              message.key.toString(),
              partition,
              message.offset,
              performance.now() - commitStarted,
            );
          if (windowObserver)
            windowObserver.observe(message.key.toString(), { partition, offset: message.offset });
          else rows.push({ partition, offset: message.offset });
          observedValueBytes += message.value?.byteLength ?? 0;
          observedKinds[
            expected === null ? 'tombstone' : expected.length === 0 ? 'empty' : 'binary'
          ]++;
        } catch (cause) {
          fault = cause;
          throw cause;
        }
      },
    });
    await waitKafka(() => consumer.assignment().length === 2);
    bridge = createServer((request, response) => {
      if (tasks.size >= 8) {
        response.writeHead(503, { connection: 'close' }).end();
        return;
      }
      const task = (async () => {
        assert.equal(request.method, 'POST');
        assert.equal(request.url, '/receipts');
        const actual = Buffer.from(request.headers.authorization ?? ''),
          expected = Buffer.from('Bearer ' + fixture.observerKey);
        assert.equal(actual.length, expected.length);
        assert.ok(timingSafeEqual(actual, expected));
        const chunks = [];
        let bytes = 0;
        for await (const chunk of request) {
          bytes += chunk.length;
          assert.ok(bytes <= 16384);
          chunks.push(chunk);
        }
        const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.ok(observed.has(value.marker));
        if (windowObserver) {
          assert.ok(['verification', 'window'].includes(value.phase));
          if (value.phase === 'verification') {
            await waitKafka(() => fault || windowObserver.verificationReady(value.marker));
            if (fault) throw fault;
            windowObserver.confirmVerification(value.marker, value.receipts);
          } else {
            windowObserver.preflight(value.marker, value.receipts);
            await waitKafka(() => fault || windowObserver.pending(value.marker));
            if (fault) throw fault;
            windowObserver.confirm(value.marker, value.receipts);
          }
          response.writeHead(200).end();
          return;
        }
        assert.ok(['verification', 'sampling'].includes(value.phase));
        const sampling = value.phase === 'sampling',
          phaseConfirmed = sampling ? sampledConfirmed : confirmed,
          expectedCount = sampling ? samplingRecords : 3,
          end = sampling ? recordsPerProfile : 3;
        assert.ok(!phaseConfirmed.has(value.marker));
        if (sampling) assert.ok(measure && confirmed.has(value.marker));
        assert.ok(Array.isArray(value.receipts) && value.receipts.length === expectedCount);
        await waitKafka(() => fault || observed.get(value.marker).length === end);
        if (fault) throw fault;
        assert.deepEqual(value.receipts, observed.get(value.marker).slice(sampling ? 3 : 0, end));
        phaseConfirmed.add(value.marker);
        response.writeHead(200).end();
      })()
        .catch(() => response.writeHead(400).end())
        .finally(() => tasks.delete(task));
      tasks.add(task);
    });
    await new Promise((done, reject) => {
      bridge.once('error', reject);
      bridge.listen(0, '127.0.0.1', done);
    });
    fixture.observerUrl = 'http://127.0.0.1:' + bridge.address().port;
    privacyValues.push(fixture.observerUrl);
    return {
      fixture,
      privacyValues,
      close,
      async measurements() {
        assert.ok(windowMeasurements);
        assert.equal(fault, undefined);
        windowObserver.complete();
        administrator = client.admin();
        try {
          await administrator.connect();
          const { KafkaJS } = createRequire(import.meta.url)('@confluentinc/kafka-javascript');
          const topicOffsets = await administrator.fetchTopicOffsets(fixture.topic, {
            timeout: 5000,
            isolationLevel: KafkaJS.IsolationLevel.READ_UNCOMMITTED,
          });
          const groups = await administrator.fetchOffsets({
            groupId,
            topics: [fixture.topic],
            timeout: 5000,
          });
          assert.equal(groups.length, 1);
          assert.equal(groups[0].topic, fixture.topic);
          return windowMeasurements.complete(topicOffsets, groups[0].partitions);
        } finally {
          await administrator.disconnect();
          administrator = undefined;
        }
      },
      verify(expectedRecords = 4 * recordsPerProfile) {
        assert.equal(fault, undefined);
        if (windowObserver) {
          const summary = windowObserver.complete();
          assert.equal(summary.actualObservedRecords, expectedRecords);
          return {
            ...summary,
            observedValueBytes,
            observedKinds: { ...observedKinds },
            observerResources: null,
            brokerResources: null,
            receiptSemantics:
              'Broker receipts and independent observer commits do not establish application commitment or end-to-end exactly once',
            releaseGate: false,
          };
        }
        assert.equal(confirmed.size, 4);
        assert.equal(sampledConfirmed.size, measure ? 4 : 0);
        assert.ok([...observed.values()].every((rows) => rows.length === recordsPerProfile));
        const actualObservedRecords = [...observed.values()].reduce(
          (sum, rows) => sum + rows.length,
          0,
        );
        assert.equal(actualObservedRecords, expectedRecords);
        return {
          actualObservedRecords,
          matchedProfileReceipts: confirmed.size,
          matchedSamplingProfiles: sampledConfirmed.size,
          observedValueBytes,
          observedKinds: { ...observedKinds },
          maximumRetainedReceiptRows: 4 * recordsPerProfile,
          observerResources: null,
          brokerResources: null,
          receiptSemantics:
            'Replication-policy broker receipts and independent observer commits are distinct; no application commitment or end-to-end exactly-once claim',
          releaseGate: false,
        };
      },
    };
  } catch (cause) {
    await close();
    throw cause;
  }
}
