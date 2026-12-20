// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { COMPONENTS, createApplication } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { loggingPlugin } from '@arkenivajs/logging';
import { fixtureAdmission, fixtureLimit, guardFixture } from '../fixture-admission.mjs';

test('Fixture ceilings cover the declared loads and reject unknown policies', () => {
  for (const [name, maximum] of Object.entries({
    routing: 128,
    http2: 128,
    subscription: 256,
    sustained: 12000,
  })) {
    const policy = fixtureLimit(name);
    assert.equal(policy.max, maximum);
    assert.equal(policy.timeWindow, 1000);
    assert.equal(policy.skipOnError, false);
  }
  assert.throws(() => fixtureLimit('constructor'), /Unknown fixture/);
});

for (const mode of ['BASELINE', 'FRAMEWORK'])
  test(
    mode + ' rejects excess requests before authorization across routes and socket identities',
    async (t) => {
      let calls = 0,
        app,
        server;
      const routes = (instance) => {
        instance.addHook('preValidation', async () => {
          calls++;
        });
        instance.get('/one', async () => ({ ok: true }));
        instance.get('/two', async () => ({ ok: true }));
      };
      try {
        if (mode === 'BASELINE') {
          server = Fastify();
          await server.register(rateLimit, fixtureLimit('routing'));
          guardFixture(server);
          routes(server);
        } else {
          app = await createApplication({
            service: { name: 'admission-test', version: '1.0.0', environment: 'test' },
            http: { host: '127.0.0.1', port: 0 },
            logging: { level: 'silent' },
            plugins: [
              loggingPlugin(),
              apiPlugin(),
              fixtureAdmission(COMPONENTS.api, 'routing'),
              {
                id: 'admission-test',
                version: '1.0.0',
                capabilities: new Set(),
                dependencies: ['api', 'benchmark-admission'],
                init(context) {
                  server = context.require(COMPONENTS.api).native();
                  routes(server);
                },
                close() {},
              },
            ],
          });
          await app.start();
        }
        await server.ready();
        let now = Date.now();
        t.mock.method(Date, 'now', () => now);
        const send = (index) =>
          server.inject({
            method: 'GET',
            url: index % 2 ? '/one' : '/two',
            remoteAddress: '192.0.2.' + (index + 1),
            headers: { 'x-forwarded-for': '198.51.100.' + (index + 1) },
          });
        const responses = await Promise.all(Array.from({ length: 130 }, (_, i) => send(i)));
        assert.equal(calls, 128);
        assert.equal(responses.filter((response) => response.statusCode === 200).length, 128);
        for (const response of responses.filter((response) => response.statusCode !== 200)) {
          assert.equal(response.statusCode, 429);
          assert.equal(response.headers['retry-after'], '1');
          assert.equal(response.headers['cache-control'], 'no-store');
          assert.deepEqual(response.json(), { error: 'EK_HTTP_RATE_LIMIT' });
        }
        now += 999;
        assert.equal((await send(0)).statusCode, 429);
        now++;
        assert.equal((await send(0)).statusCode, 200);
        assert.equal(calls, 129);
      } finally {
        t.mock.restoreAll();
        if (app) await app.stop();
        else await server?.close();
      }
    },
  );
