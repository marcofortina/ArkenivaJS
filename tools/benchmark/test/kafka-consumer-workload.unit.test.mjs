// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createKafkaConsumerWorkload } from '../kafka-consumer-workload.mjs';
import { kafkaValues, kafkaHeaders } from '../kafka-workload.mjs';

function fixture(maximum = 9) {
  return {
    checkedWindow: true,
    recordsPerProfile: maximum,
    markers: ['one', 'two', 'three', 'four'],
    marker: 'one',
    groupId: 'private-unit-group',
    topic: 'orders.created',
    payload: 'private-unit-value',
    tenantHint: 'untrusted-unit-hint',
    controlUrl: 'http://127.0.0.1:1',
    controlKey: 'unit-only',
  };
}
function provider(t, config, options = {}) {
  let handler,
    publications = 0,
    commits = 0,
    closes = 0;
  const service = {
    async consume(settings, action) {
      assert.equal(settings.groupId, config.groupId);
      handler = action;
      return {
        async close() {
          closes++;
        },
      };
    },
  };
  t.mock.method(globalThis, 'fetch', async (url, request) => {
    const body = JSON.parse(request.body);
    assert.equal(body.marker, config.marker);
    if (url.endsWith('/ready')) return new globalThis.Response(JSON.stringify({ ready: true }));
    if (url.endsWith('/publish')) {
      publications++;
      const receipt = { partition: 1, offset: String(9007199254741000n + BigInt(body.index)) };
      const record = {
        ...receipt,
        topic: config.topic,
        key: Buffer.from(config.marker),
        value: kafkaValues(config)[body.index % 3],
        headers: {
          ...kafkaHeaders(config),
          duplicate: [Buffer.from('first'), Buffer.from([0, 255]), null, Buffer.alloc(0)],
        },
      };
      if (body.index >= 3) options.mutate?.(record);
      await handler(record);
      return new globalThis.Response(JSON.stringify(receipt));
    }
    assert.ok(url.endsWith('/commit'));
    commits++;
    if (body.index >= 3) await options.commit?.();
    return new globalThis.Response(JSON.stringify({ committed: true }), {
      status: body.index >= 3 && options.refuse ? 400 : 200,
    });
  });
  return { service, counts: () => ({ publications, commits, closes }) };
}

test('Kafka consumer workloads verify actual handler data before accepting independent commit visibility', async (t) => {
  const config = fixture(),
    f = provider(t, config),
    active = await createKafkaConsumerWorkload(f.service, config);
  assert.throws(() => active.validate('unknown'));
  for (let index = 0; index < 6; index++) {
    const row = await active.workload.deliverAndCommit();
    await assert.rejects(active.workload.deliverAndCommit(), /owns admission/);
    active.validate('deliverAndCommit')(row);
  }
  const result = active.complete(
    [{ operation: 'deliverAndCommit', helperCalls: 4, warmupHelperCalls: 2 }],
    true,
  );
  assert.equal(result.actualHandledRecords, 9);
  assert.equal(result.independentlyConfirmedCommits, 9);
  assert.equal(result.sampledRecords, 4);
  assert.equal(result.warmupRecords, 2);
  assert.equal(result.retainedPendingRowsAfterCompletion, 0);
  assert.equal(result.commitVisibility.rawLatencyMs.length, 9);
  assert.doesNotMatch(JSON.stringify(result), /900719925474|private-unit/);
  await assert.rejects(active.workload.deliverAndCommit());
  await active.close();
  assert.deepEqual(f.counts(), { publications: 9, commits: 9, closes: 1 });
});

test('Kafka consumer admission stays owned while the independent broker probe is pending', async (t) => {
  let release, entered;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      entered = done;
    });
  const config = fixture(4),
    f = provider(t, config, {
      commit: async () => {
        entered();
        await gate;
      },
    });
  const active = await createKafkaConsumerWorkload(f.service, config),
    pending = active.workload.deliverAndCommit();
  try {
    await ready;
    await assert.rejects(active.workload.deliverAndCommit(), /owns admission/);
    assert.equal(f.counts().publications, 4);
  } finally {
    release();
  }
  active.validate('deliverAndCommit')(await pending);
  assert.equal(
    active.complete([{ operation: 'deliverAndCommit', helperCalls: 1, warmupHelperCalls: 0 }], true)
      .actualHandledRecords,
    4,
  );
  await active.close();
});

test('Kafka consumer failures cannot replay publications, skip wire validation or accept missing commit observations', async (t) => {
  for (const options of [
    { refuse: true },
    {
      mutate: (record) => {
        record.value = Buffer.from('corrupt');
      },
    },
    {
      mutate: (record) => {
        record.verifiedTenant = { tenantId: 'forged' };
      },
    },
    {
      commit: async () => {
        throw new Error('Injected broker observation failure');
      },
    },
  ]) {
    const config = fixture(4),
      f = provider(t, config, options);
    const active = await createKafkaConsumerWorkload(f.service, config);
    await assert.rejects(active.workload.deliverAndCommit());
    await assert.rejects(active.workload.deliverAndCommit());
    assert.throws(() => active.complete([], true));
    assert.equal(f.counts().publications, 4);
    await active.close();
  }
});
