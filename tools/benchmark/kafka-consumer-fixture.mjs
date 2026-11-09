// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import {
  kafkaConnection,
  nativeKafkaClient,
  kafkaValues,
  kafkaHeaders,
} from './kafka-workload.mjs';
import { createKafkaConsumerControl } from './kafka-consumer-control.mjs';

/** Inject actual native records and verify the separate consumer group's broker commits. */
export async function startKafkaConsumerFixture(expected, checkedWindow = false) {
  assert.equal(process.env.ARKENIVA_KAFKA_DISPOSABLE, '1');
  assert.equal(process.env.ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE, '1');
  assert.ok(process.env.ARKENIVA_KAFKA_SECRETS);
  assert.equal(typeof checkedWindow, 'boolean');
  const token = randomBytes(16).toString('hex');
  const major = process.versions.node.split('.')[0];
  assert.ok(['22', '24', '26'].includes(major));
  const topics = ['baseline', 'framework', 'standard', 'detailed'].map(
    (mode) => 'orders.consumer-benchmark-' + major + '-' + mode,
  );
  const fixture = {
    checkedWindow,
    recordsPerProfile: expected,
    broker: '127.0.0.1:19094',
    topic: topics[0],
    topics,
    consumerComparison: true,
    caFile: join(process.env.ARKENIVA_KAFKA_SECRETS, 'ca.pem'),
    secretFile: join(process.env.ARKENIVA_KAFKA_SECRETS, 'fixture-allowed.json'),
    markers: Array.from({ length: 4 }, (_, index) => 'owned-kafka-consumer-' + token + '-' + index),
    groupIds: Array.from(
      { length: 4 },
      (_, index) => 'owned-secure-consumer-' + token + '-' + index,
    ),
    payload: 'owned-kafka-consumer-private-payload',
    tenantHint: 'untrusted-kafka-consumer-' + token,
    controlKey: randomBytes(32).toString('base64url'),
  };
  kafkaConnection(fixture);
  const control = createKafkaConsumerControl(fixture.markers, expected);
  const credential = JSON.parse(await readFile(fixture.secretFile, 'utf8'));
  const privacyValues = [
    fixture.broker,
    ...fixture.topics,
    fixture.caFile,
    fixture.secretFile,
    ...fixture.markers,
    ...fixture.groupIds,
    fixture.payload,
    fixture.tenantHint,
    fixture.controlKey,
    credential.username,
    credential.password,
    '127.0.0.1',
  ];
  let producer, admin, bridge, closing;
  const tasks = new Set();
  const close = () =>
    (closing ??= (async () => {
      if (bridge?.listening) {
        bridge.closeAllConnections();
        await new Promise((done) => bridge.close(done));
      }
      await Promise.allSettled([...tasks]);
      const results = await Promise.allSettled([producer?.disconnect(), admin?.disconnect()]);
      assert.ok(
        results.every((result) => result.status === 'fulfilled'),
        'The native Kafka consumer fixture did not close',
      );
    })());
  const poll = async (check) => {
    const deadline = performance.now() + 10000;
    while (true) {
      const value = await check();
      if (value !== undefined) return value;
      assert.ok(
        performance.now() < deadline,
        'The actual Kafka consumer broker observation exceeded its deadline',
      );
      await delay(20);
    }
  };
  try {
    const client = await nativeKafkaClient(fixture, 'owned-consumer-injector-' + token);
    producer = client.producer({
      kafkaJS: { idempotent: true, acks: -1, allowAutoTopicCreation: false },
      'message.timeout.ms': 10000,
      'queue.buffering.max.messages': 8,
    });
    admin = client.admin();
    await producer.connect();
    await admin.connect();
    bridge = createServer((request, response) => {
      if (tasks.size >= 8) {
        response.writeHead(503, { connection: 'close' }).end();
        return;
      }
      const task = (async () => {
        assert.equal(request.method, 'POST');
        assert.ok(['/ready', '/publish', '/commit'].includes(request.url));
        const actual = Buffer.from(request.headers.authorization ?? ''),
          expectedKey = Buffer.from('Bearer ' + fixture.controlKey);
        assert.equal(actual.length, expectedKey.length);
        assert.ok(timingSafeEqual(actual, expectedKey));
        const chunks = [];
        let bytes = 0;
        for await (const chunk of request) {
          bytes += chunk.length;
          assert.ok(bytes <= 16384);
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const selected = fixture.markers.indexOf(body.marker);
        assert.ok(selected >= 0);
        const groupId = fixture.groupIds[selected],
          topic = fixture.topics[selected];
        let result;
        if (request.url === '/ready') {
          control.ready(body.marker);
          result = { ready: true };
        } else if (request.url === '/publish') {
          result = await control.publish(body.marker, body.index, async () => {
            const rows = await producer.send({
              topic,
              messages: [
                {
                  key: Buffer.from(body.marker),
                  value: kafkaValues(fixture)[body.index % 3],
                  headers: kafkaHeaders(fixture),
                },
              ],
            });
            assert.equal(rows.length, 1);
            assert.equal(rows[0].errorCode, 0);
            assert.equal(rows[0].topicName, topic);
            return { partition: rows[0].partition, offset: rows[0].baseOffset };
          });
        } else {
          result = await control.confirm(
            body.marker,
            body.index,
            body.receipt,
            (partition, target) =>
              poll(async () => {
                const topics = await admin.fetchOffsets({
                  groupId,
                  topics: [topic],
                  timeout: 2000,
                });
                assert.ok(Array.isArray(topics) && topics.length <= 1);
                if (topics.length === 0) return undefined;
                assert.equal(topics[0].topic, topic);
                const row = topics[0].partitions.find((entry) => entry.partition === partition);
                if (row === undefined) return undefined;
                assert.ok(!row.error);
                assert.ok(
                  typeof row.offset === 'string' &&
                    /^(?:-1001|0|[1-9][0-9]{0,18})$/.test(row.offset),
                );
                return BigInt(row.offset) >= BigInt(target) ? row.offset : undefined;
              }),
          );
        }
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(result));
      })()
        .catch(() => {
          response.writeHead(400).end();
        })
        .finally(() => tasks.delete(task));
      tasks.add(task);
    });
    await new Promise((done, reject) => {
      bridge.once('error', reject);
      bridge.listen(0, '127.0.0.1', done);
    });
    fixture.controlUrl = 'http://127.0.0.1:' + bridge.address().port;
    privacyValues.push(fixture.controlUrl);
    return { fixture, privacyValues, close, verify: () => control.complete() };
  } catch (error) {
    await close();
    throw error;
  }
}
