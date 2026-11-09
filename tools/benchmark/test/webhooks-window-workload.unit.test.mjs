// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { nativeWebhooks, verifyWebhooks } from '../webhooks-workload.mjs';
import { webhookWindowWorkload } from '../webhooks-window-workload.mjs';

test('Checked webhook accounting consumes real HMAC results and refuses unverified pairs', async () => {
  const secret = randomBytes(32),
    claims = new Set();
  // This bounded unit provider checks native crypto/accounting, never SQL durability or performance.
  const server = createServer((request, response) => {
    void (async () => {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const { method, args } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      let result;
      if (method === 'secret') result = { encoded: secret.toString('base64url'), version: 'one' };
      else if (method === 'authorize')
        result = {
          issuer: 'unit-issuer',
          subject: 'unit-subject',
          tenant: { tenantId: 'unit-tenant' },
        };
      else {
        assert.equal(method, 'claimOnce');
        assert.equal(args[0], 'webhooks.nonces.v1');
        result = !claims.has(args[1]);
        claims.add(args[1]);
      }
      response
        .writeHead(200, { 'content-type': 'application/json' })
        .end(JSON.stringify({ result }));
    })().catch(() => response.writeHead(500).end('{}'));
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  try {
    const fixture = {
        endpoint: 'http://127.0.0.1:' + server.address().port + '/provider',
        bearer: 'unit-private-bearer',
        marker: 'unit-private-payload',
        checkedWindow: true,
      },
      service = nativeWebhooks(fixture),
      operation = 'sign-and-durable-verify';
    for (const maxCalls of [0, 4801, 1.5])
      assert.throws(() => webhookWindowWorkload(service, fixture, { maxCalls }));
    await verifyWebhooks(service, fixture);
    const active = webhookWindowWorkload(service, fixture, { maxCalls: 3 }),
      check = active.validate(operation),
      elapsed = [];
    assert.throws(() => active.validate('unknown'));
    for (let i = 0; i < 3; i++) {
      const began = process.hrtime.bigint(),
        result = await active.workload[operation]();
      elapsed.push(Number(process.hrtime.bigint() - began) / 1e6);
      assert.throws(() => check(false));
      check(result);
    }
    await assert.rejects(active.workload[operation]());
    const result = await active.complete([
      {
        operation,
        sampleCount: 2,
        helperCalls: 2,
        warmupHelperCalls: 1,
        rawLatency: { unit: 'batch-milliseconds', values: elapsed.slice(1) },
      },
    ]);
    assert.equal(result.actualPairedCallbacks, 3);
    assert.equal(result.successfulPairedVerifications, 3);
    assert.equal(result.checkedPairedResults, 3);
    assert.equal(result.finalReplayDenials, 1);
    assert.equal(result.retainedReplayReceiptsAfterCompletion, 0);
    assert.equal(result.activeCallbacks, 0);
    assert.equal(claims.size, 4);
    await assert.rejects(active.workload[operation]());
    await assert.rejects(active.complete([]));
    await verifyWebhooks(service, fixture);
    const unchecked = webhookWindowWorkload(service, fixture);
    unchecked.validate(operation);
    await unchecked.workload[operation]();
    await unchecked.workload[operation]();
    await assert.rejects(unchecked.complete([{ operation, helperCalls: 1, warmupHelperCalls: 1 }]));
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    secret.fill(0);
  }
});
