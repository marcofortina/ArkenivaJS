// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createNatsBus } from '@arkenivajs/messaging';
import { createSharedSubscriptionServer } from './graphql-subscription-shared-server.mjs';
import { subscriptionFailure } from './graphql-subscription-evidence.mjs';

let server, configuration, closing;
const close = () => (closing ??= server?.close());
const reply = (id, value) => process.send?.({ id, ...value });
process.on('message', (message) => {
  void (async () => {
    let result;
    if (message.command === 'start') {
      assert.equal(server, undefined);
      configuration = message.input;
      server = await createSharedSubscriptionServer(configuration);
      result = { origin: server.origin, ...server.snapshot() };
    } else if (message.command === 'snapshot') result = server.snapshot();
    else if (message.command === 'ready') {
      await server.ready(message.input.count);
      result = server.snapshot();
    } else if (message.command === 'publish') {
      await server.publish(message.input.actor, message.input.value);
      result = server.snapshot();
    } else if (message.command === 'uncertain') {
      let failure;
      try {
        await server.publish(0, 777777, { timeoutMs: 100 });
      } catch (error) {
        failure = error;
      }
      assert.equal(failure?.code, 'EK_TIMEOUT');
      assert.equal(failure?.details?.outcome, 'unknown');
      result = { publicationAttempts: 1, code: failure.code, outcome: 'unknown' };
    } else if (message.command === 'health') result = { healthy: await server.health() };
    else if (message.command === 'closed-broker') {
      const variable = 'ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS';
      assert.equal(process.env[variable], undefined);
      process.env[variable] = configuration.fixture.closedBrokerUrl;
      let owner, failure;
      try {
        owner = await createNatsBus({ connectionStringEnv: variable, async onError() {} });
      } catch (error) {
        failure = error;
      } finally {
        try {
          await owner?.close({ timeoutMs: 5000 });
        } finally {
          delete process.env[variable];
        }
      }
      assert.ok(failure);
      assert.ok(['EK_BACKEND_UNAVAILABLE', 'EK_TIMEOUT'].includes(failure.code));
      result = { rejected: true, ...subscriptionFailure('closed-broker', failure) };
    } else if (message.command === 'instrumentation') result = await server.instrumentation();
    else if (message.command === 'close') result = await close();
    else throw new Error('Unsupported owned shared-pod command');
    reply(message.id, { ok: true, result });
    if (message.command === 'close') process.disconnect();
  })().catch((error) =>
    reply(message.id, { ok: false, failure: subscriptionFailure(message.command, error) }),
  );
});
process.once('disconnect', () => {
  void close()?.catch(() => {
    process.exitCode = 1;
  });
});
for (const signal of ['SIGTERM', 'SIGINT'])
  process.once(signal, () => {
    void Promise.resolve(close()).then(
      () => process.exit(0),
      () => process.exit(1),
    );
  });
