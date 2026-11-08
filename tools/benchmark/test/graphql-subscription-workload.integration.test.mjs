// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { startGraphqlFixture } from '../graphql-fixture.mjs';
import { subscriptionDeliveryPhase } from '../graphql-subscription-worker.mjs';
import {
  createSubscriptionServer,
  createSubscriptionClient,
  subscriptionProfiles,
  subscriptionSlowConsumerControl,
} from '../graphql-subscription-workload.mjs';

for (const mode of ['BASELINE', 'FRAMEWORK'])
  test(
    `Paced ${mode} WSS retains the full window and a hundred tenant-isolated deliveries`,
    { timeout: 30000 },
    async () => {
      const authority = await startGraphqlFixture(),
        clients = [];
      let server;
      try {
        server = await createSubscriptionServer(authority.fixture, mode);
        for (let index = 0; index < 100; index++) {
          const client = await createSubscriptionClient(server, authority.fixture, index % 2);
          clients.push(client);
          client.start();
        }
        await server.source.ready(100);
        assert.equal(server.physicalConnections(), 100);
        const result = await subscriptionDeliveryPhase(server, clients, 1, {
          paced: true,
          retain: true,
          sequenceBase: 7000,
        });
        assert.equal(result.rounds, 1);
        assert.equal(result.actualDeliveries, 100);
        assert.equal(result.publishCalls, 2);
        assert.ok(result.elapsedMs >= 1000);
        assert.equal(result.rows.length, 100);
        assert.equal(new Set(result.rows.map((row) => row.connection)).size, 100);
        assert.ok(result.rows.every((row) => row.event === 0 && row.latencyMs >= 0));
        assert.ok(
          clients.every((client) => client.stats().received === 1 && client.stats().errors === 0),
        );
        await Promise.all(clients.map((client) => client.close()));
        await server.source.ready(0);
        await server.retired();
        assert.equal(server.source.stats().dropped, 0);
        assert.equal(server.physicalConnections(), 0);
        assert.ok(clients.every((client) => client.stats().physicalConnections === 0));
        await server.close();
      } finally {
        await Promise.allSettled(clients.map((client) => client.close()));
        try {
          await server?.close();
        } finally {
          await authority.close();
        }
      }
    },
  );

for (const mode of subscriptionProfiles)
  test(
    `Owned ${mode} WSS verifies signed tenants and physically retires a hundred subscriptions`,
    { timeout: 30000 },
    async () => {
      const authority = await startGraphqlFixture(),
        clients = [];
      let server,
        bodies = 0;
      const collector = createServer((request, response) => {
        const chunks = [];
        let bytes = 0;
        request.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 4194304) request.destroy();
          else chunks.push(chunk);
        });
        request.on('end', () => {
          const text = Buffer.concat(chunks).toString();
          for (const value of [
            authority.fixture.token,
            authority.fixture.otherTenantToken,
            authority.fixture.invalidToken,
          ])
            assert.equal(text.includes(value), false);
          bodies++;
          response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
        });
      });
      await new Promise((resolve) => collector.listen(0, '127.0.0.1', resolve));
      try {
        server = await createSubscriptionServer(
          authority.fixture,
          mode,
          'http://127.0.0.1:' + collector.address().port,
        );
        for (const options of [
          { token: authority.fixture.invalidToken },
          { origin: 'https://foreign.invalid' },
          { untrusted: true },
        ])
          await assert.rejects(createSubscriptionClient(server, authority.fixture, 0, options));
        assert.equal(server.source.stats().acquired, 0);
        for (let index = 0; index < 100; index++) {
          const client = await createSubscriptionClient(server, authority.fixture, index % 2);
          clients.push(client);
          client.start();
        }
        await server.source.ready(100);
        assert.equal(server.physicalConnections(), 100);
        for (let sequence = 0; sequence < 3; sequence++) {
          const deliveries = clients.map((client, index) =>
            client.expect(sequence * 2 + (index % 2)),
          );
          await server.publish(0, sequence * 2);
          await server.publish(1, sequence * 2 + 1);
          const delays = await Promise.all(deliveries);
          assert.ok(delays.every((value) => Number.isFinite(value) && value >= 0));
        }
        assert.ok(
          clients.every((client) => client.stats().received === 3 && client.stats().errors === 0),
        );
        await Promise.all(clients.map((client) => client.close()));
        await server.source.ready(0);
        await server.retired();
        assert.equal(server.source.stats().acquired, server.source.stats().retired);
        assert.equal(server.source.stats().dropped, 0);
        const slow = await subscriptionSlowConsumerControl(server, authority.fixture);
        assert.equal(slow.observedSourceDrops, 1);
        assert.equal(server.source.stats().queued, 0);
        if (server.graphql) {
          assert.equal(server.graphql.stats().activeSubscriptions, 0);
          assert.equal(server.graphql.stats().activeOperations, 0);
        }
        const usage = await server.instrumentation();
        if (usage.enabled) {
          assert.equal(usage.connectionParents, 102);
          assert.equal(usage.sourceChildren, 102);
          assert.equal(usage.eventChildren, 308);
          assert.ok(bodies > 0);
        }
      } finally {
        try {
          await Promise.allSettled(clients.map((client) => client.close()));
        } finally {
          try {
            await server?.close();
          } finally {
            collector.closeAllConnections();
            await new Promise((resolve) => collector.close(resolve));
            await authority.close();
          }
        }
      }
    },
  );
