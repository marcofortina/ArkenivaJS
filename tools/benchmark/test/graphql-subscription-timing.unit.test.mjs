// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { subscriptionDeliveryPhase } from '../graphql-subscription-worker.mjs';

test('Early timer wakes cannot advance WSS publications or shorten the complete paced window', async () => {
  let now = 0,
    waits = 0,
    flushes = 0;
  const published = [],
    expectations = [],
    retained = [],
    clients = Array.from({ length: 100 }, (_, connection) => ({
      expect(sequence) {
        expectations.push({ connection, sequence });
        return Promise.resolve(1.25);
      },
      stats: () => ({ errors: 0 }),
    })),
    server = {
      async publish(tenant, sequence) {
        published.push({ tenant, sequence, at: now });
      },
      async flush() {
        flushes++;
      },
      source: { stats: () => ({ dropped: 0 }) },
    };
  const result = await subscriptionDeliveryPhase(
    server,
    clients,
    3,
    {
      paced: true,
      retain: true,
      sequenceBase: 17,
      onRound(rows) {
        retained.push(...rows);
      },
    },
    {
      now: () => now,
      async wait(milliseconds) {
        assert.ok(++waits < 20, 'Deadline waiting must remain bounded for this progressing clock');
        await setImmediate();
        now += Math.max(0, milliseconds - 0.25);
      },
    },
  );
  assert.equal(result.actualDeliveries, 300);
  assert.equal(result.publishCalls, 6);
  assert.equal(flushes, 3);
  assert.equal(result.rows.length, 300);
  assert.deepEqual(retained, result.rows);
  assert.equal(expectations.length, 300);
  for (let round = 0; round < 3; round++) {
    for (let tenant = 0; tenant < 2; tenant++) {
      const row = published[round * 2 + tenant];
      assert.equal(row.tenant, tenant);
      assert.equal(row.sequence, (17 + round) * 2 + tenant);
      assert.ok(row.at >= round * 1000, 'Publication must not precede its offered slot');
    }
    for (let connection = 0; connection < 100; connection++)
      assert.deepEqual(expectations[round * 100 + connection], {
        connection,
        sequence: (17 + round) * 2 + (connection % 2),
      });
  }
  assert.ok(result.elapsedMs >= 3000, 'The complete paced window must elapse');
});
