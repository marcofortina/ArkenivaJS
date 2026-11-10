// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { Agent, request } from 'node:http';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createPureCollector } from '../pure-collector.mjs';

const marker = 'owned-private-export-value';
async function withCollector(work, values = [marker]) {
  const { server, snapshot } = createPureCollector(values);
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  try {
    await work('http://127.0.0.1:' + server.address().port, snapshot);
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
}

function send(endpoint, { body = '{}', method = 'POST', path = '/v1/metrics' } = {}) {
  return new Promise((done) => {
    const client = request(
      new URL(path, endpoint),
      { method, agent: false, headers: { 'content-length': Buffer.byteLength(body) } },
      (response) => {
        response.resume();
        response.once('end', () => done({ status: response.statusCode }));
      },
    );
    client.once('error', (error) => done({ error: error.code }));
    client.end(body);
  });
}

test('The owned collector accepts actual JSON exports and returns immutable numeric snapshots', async () => {
  await withCollector(async (endpoint, snapshot) => {
    assert.equal((await send(endpoint)).status, 200);
    assert.equal((await send(endpoint, { path: '/v1/traces' })).status, 200);
    const observed = snapshot();
    assert.equal(observed.receivedBodies, 2);
    assert.equal(observed.totalBytes, 4);
    assert.equal(observed.rejectedExports, 0);
    assert.equal(
      Object.values(observed.rejectionStages).reduce((a, b) => a + b, 0),
      0,
    );
    assert.throws(() => {
      observed.rejectionStages.privacy = 5;
    }, TypeError);
    assert.equal(snapshot().rejectionStages.privacy, 0);
  });
});

for (const [stage, options] of [
  ['path', { path: '/private/' + marker }],
  ['method', { method: 'GET' }],
  ['json', { body: '{"value":"' + marker + '"' }],
  ['privacy', { body: JSON.stringify({ value: marker }) }],
])
  test('Actual collector refusals retain only the fixed ' + stage + ' category', async () => {
    await withCollector(async (endpoint, snapshot) => {
      assert.equal((await send(endpoint, options)).status, 500);
      const observed = snapshot();
      assert.equal(observed.receivedBodies, 0);
      assert.equal(observed.rejectedExports, 1);
      assert.equal(observed.rejectionStages[stage], 1);
      assert.equal(
        Object.values(observed.rejectionStages).reduce((a, b) => a + b, 0),
        1,
      );
      assert.equal(JSON.stringify(observed).includes(marker), false);
    });
  });

test('Collector request capacity accepts exactly 1 MiB and refuses the next byte', async () => {
  await withCollector(async (endpoint, snapshot) => {
    assert.equal((await send(endpoint, { body: ' '.repeat(1048574) + '{}' })).status, 200);
    assert.notEqual((await send(endpoint, { body: ' '.repeat(1048575) + '{}' })).status, 200);
    assert.equal(snapshot().receivedBodies, 1);
    assert.equal(snapshot().rejectedExports, 1);
    assert.equal(snapshot().rejectionStages['request-capacity'], 1);
    assert.ok(snapshot().totalBytes > 1048576);
  });
});

test('Collector aggregate capacity remains 4 MiB across otherwise valid exports', async () => {
  await withCollector(async (endpoint, snapshot) => {
    for (let index = 0; index < 4; index++)
      assert.equal((await send(endpoint, { body: ' '.repeat(1048574) + '{}' })).status, 200);
    assert.equal(snapshot().totalBytes, 4194304);
    assert.notEqual((await send(endpoint)).status, 200);
    assert.equal(snapshot().receivedBodies, 4);
    assert.equal(snapshot().rejectedExports, 1);
    assert.equal(snapshot().rejectionStages['aggregate-capacity'], 1);
    assert.equal(snapshot().totalBytes, 4194306);
  });
});

test('Mutating a caller-owned privacy list cannot remove the captured refusal', async () => {
  const values = [marker];
  await withCollector(async (endpoint, snapshot) => {
    values.length = 0;
    assert.equal((await send(endpoint, { body: JSON.stringify({ value: marker }) })).status, 500);
    assert.equal(snapshot().rejectionStages.privacy, 1);
  }, values);
});

test(
  'Idle export connections remain available until the collector owner closes them',
  { timeout: 12000 },
  async () => {
    const { server, snapshot } = createPureCollector([marker]);
    const agent = new Agent({ keepAlive: true, maxSockets: 1, maxFreeSockets: 1 });
    await new Promise((done) => server.listen(0, '127.0.0.1', done));
    const endpoint = 'http://127.0.0.1:' + server.address().port + '/v1/traces';
    const post = () =>
      new Promise((done, reject) => {
        let socket;
        const client = request(
          endpoint,
          { method: 'POST', agent, headers: { 'content-length': 2 } },
          (response) => {
            response.resume();
            response.once('end', () => done({ status: response.statusCode, socket }));
          },
        );
        client.once('socket', (value) => {
          socket = value;
        });
        client.once('error', reject);
        client.end('{}');
      });
    try {
      const first = await post();
      assert.equal(first.status, 200);
      await delay(6200);
      const second = await post();
      assert.equal(second.status, 200);
      assert.ok(first.socket === second.socket, 'The owned export connection was not retained');
      assert.equal(snapshot().receivedBodies, 2);
      assert.equal(snapshot().rejectedExports, 0);
      const closed = new Promise((done) => second.socket.once('close', done));
      server.closeAllConnections();
      await closed;
      assert.equal(second.socket.destroyed, true);
    } finally {
      agent.destroy();
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
    }
  },
);
