// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { test } from 'node:test';
import type { KafkaRecord } from '../../dist/contracts.js';
import type { Connection } from '../../dist/native.js';
import { recorder } from '../../dist/observation.js';
import { Task } from '../../dist/operation.js';
import { consumption, Subscription } from '../../dist/subscription.js';

const partition = { topic: 'events', partition: 0 };
const config = { cluster: 'local', topics: ['events'], groupId: 'reader', offsetReset: 'earliest' };
type Position = { topic: string; partition: number; offset: string | null };
type Assignment = typeof partition;
type Payload = Assignment & {
  message: {
    offset: string;
    key?: Buffer;
    value: Buffer | null;
    timestamp?: string;
    headers?: Record<string, Buffer>;
  };
};

/** Drive the registered native callbacks while retaining real subscription tasks and scope tracking. */
async function fixture(
  handler: (record: KafkaRecord) => Promise<void> = async () => {},
  options: { signal?: AbortSignal; connect?: () => Promise<void> } = {},
) {
  const calls = {
    commits: [] as Position[],
    faults: [] as string[],
    lag: [] as bigint[],
    releases: 0,
    disconnects: 0,
  };
  const state = {
    read: async (): Promise<Position[]> => [{ ...partition, offset: '-1001' }],
    commit: async () => {},
    disconnect: async () => {},
    assigned: [partition],
  };
  let deliver!: (payload: Payload) => Promise<void>;
  let rebalance!: (
    error: { code: number },
    assignment: Assignment[],
    functions: { assignmentLost(): boolean },
  ) => Promise<void>;
  const connection = {
    config: { name: config.cluster, topics: config.topics, maxMessageBytes: 16 },
    consumer(_group: string, _reset: string, callback: typeof rebalance) {
      rebalance = callback;
      return {
        connect: options.connect ?? (async () => {}),
        subscribe: async () => {},
        run: async ({ eachMessage }: { eachMessage: typeof deliver }) => {
          deliver = eachMessage;
        },
        committed: () => state.read(),
        assignment: () => state.assigned,
        commitOffsets: async (entries: Position[]) => {
          calls.commits.push(...entries);
          await state.commit();
        },
        disconnect: async () => {
          calls.disconnects++;
          await state.disconnect();
        },
      };
    },
    observeLag: (_topic: string, _part: number, next: bigint) => calls.lag.push(next),
    rebalanceKind: (code: number) => (code === 1 ? 'assign' : code === 2 ? 'revoke' : 'error'),
  } as unknown as Connection;
  const controller = new AbortController();
  const subscription = new Subscription(
    connection,
    consumption(config, connection),
    handler,
    controller.signal,
    { timeoutMs: 10000, ...(options.signal ? { signal: options.signal } : {}) },
    async (work) => work(),
    (code) => {
      calls.faults.push(code);
      throw new Error('Diagnostics unavailable');
    },
    () => {
      calls.releases++;
    },
    recorder(),
  );
  const task = new Task<unknown>(
    undefined,
    controller.signal,
    () => {},
    async (operation) => subscription.start(operation),
  );
  await task.result;
  return {
    subscription,
    calls,
    state,
    controller,
    assign: (code = 1, parts = [partition], lost = false) =>
      rebalance({ code }, parts, { assignmentLost: () => lost }),
    send: (offset = '0', message: Partial<Payload['message']> = {}) =>
      deliver({ ...partition, message: { offset, value: Buffer.from('data'), ...message } }),
  };
}

test('Kafka rejects unsafe group settings and proxied handlers before delivery', async () => {
  const connection = {
    config: { name: config.cluster, topics: config.topics },
  } as unknown as Connection;
  for (const change of [
    { topics: [] },
    { topics: ['other'] },
    { topics: ['events', 'events'] },
    { groupId: 'invalid group' },
    { offsetReset: 'none' },
    { maxInFlightPerPartition: 2 },
    { failurePolicy: 'skip' },
  ])
    assert.throws(() => consumption({ ...config, ...change }, connection), {
      code: 'EK_KAFKA_CONFIG',
    });
  const valid = { ...config, maxInFlightPerPartition: 1, failurePolicy: 'stop' };
  assert.deepEqual(consumption(valid, connection), valid);
  await assert.rejects(fixture(new Proxy(async () => {}, {})), { code: 'EK_KAFKA_CONFIG' });
});

test('Cancellation before or during connect prevents consumer startup', async () => {
  for (const before of [true, false]) {
    const request = new AbortController();
    if (before) request.abort();
    let attempts = 0;
    await assert.rejects(
      fixture(undefined, {
        signal: request.signal,
        connect: async () => {
          attempts++;
          request.abort();
        },
      }),
      { code: 'EK_ABORTED' },
    );
    assert.equal(attempts, before ? 0 : 1);
  }
});

test('Kafka delivery ownership ends before detached handler continuations and offset commits', async () => {
  let detached!: () => boolean;
  const records: KafkaRecord[] = [];
  const f = await fixture(async (record) => {
    records.push(record);
    assert.equal(f.subscription.ownsDelivery(), true);
    await assert.rejects(f.subscription.handle.close(), { code: 'EK_LIFECYCLE_STATE' });
    detached = AsyncLocalStorage.bind(() => f.subscription.ownsDelivery());
    assert.equal(record.verifiedTenant, undefined);
  });
  f.state.read = async () => [{ ...partition, offset: '9007199254740993' }];
  f.state.commit = async () => {
    assert.equal(f.subscription.ownsDelivery(), false);
  };
  await f.assign();
  await f.send('9007199254740992');
  assert.equal(records.length, 0);
  await f.send('9007199254740993', {
    key: Buffer.from('key'),
    timestamp: '15',
    headers: { tenant_id: Buffer.from('foreign') },
  });
  assert.equal(detached(), false);
  assert.equal(records[0]?.timestamp, '15');
  assert.deepEqual(f.calls.commits, [{ ...partition, offset: '9007199254740994' }]);
  assert.deepEqual(f.calls.lag, [9007199254740994n]);
  await f.send('9007199254740993');
  assert.equal(records.length, 1);
  await f.subscription.handle.close();
  assert.equal(f.calls.releases, 1);
});

test('A replacement assignment cannot authorize a commit for an earlier lease', async () => {
  const f = await fixture(async () => {
    await f.assign(2);
    await f.assign();
  });
  await f.assign();
  await assert.rejects(f.send(), { code: 'EK_KAFKA_REBALANCE' });
  await assert.rejects(f.subscription.shutdown(), { code: 'EK_KAFKA_REBALANCE' });
  assert.deepEqual(f.calls.commits, []);
  assert.deepEqual(f.calls.faults, ['EK_KAFKA_REBALANCE']);
  assert.equal(f.calls.releases, 1);
});

test('Loss after offset submission reports an unknown outcome without recording lag', async () => {
  for (const failed of [false, true]) {
    const f = await fixture();
    await f.assign();
    f.state.commit = async () => {
      if (failed) throw new Error('Commit unavailable');
      f.state.assigned = [];
    };
    const code = failed ? 'EK_KAFKA_OFFSET' : 'EK_KAFKA_REBALANCE';
    await assert.rejects(f.send(), { code, details: { outcome: 'unknown' } });
    await assert.rejects(f.subscription.handle.close(), { code, details: { outcome: 'unknown' } });
    assert.deepEqual(f.calls.commits, [{ ...partition, offset: '1' }]);
    assert.deepEqual(f.calls.lag, []);
    assert.deepEqual(f.calls.faults, [code]);
    assert.equal(f.calls.releases, 1);
  }
});

test('Invalid rebalance state stops the consumer without running a handler', async () => {
  for (const scenario of ['unknown', 'foreign', 'oversized', 'missing', 'mismatch', 'invalid']) {
    const f = await fixture();
    if (scenario === 'missing') f.state.read = async () => [];
    if (scenario === 'mismatch')
      f.state.read = async () => [{ ...partition, partition: 1, offset: '2' }];
    if (scenario === 'invalid') f.state.read = async () => [{ ...partition, offset: '-2' }];
    const parts =
      scenario === 'foreign'
        ? [{ ...partition, topic: 'other' }]
        : scenario === 'oversized'
          ? Array<Assignment>(1025).fill(partition)
          : [partition];
    await f.assign(scenario === 'unknown' ? 3 : 1, parts);
    await assert.rejects(f.subscription.shutdown(), { code: 'EK_KAFKA_REBALANCE' });
    await assert.rejects(f.send(), { code: 'EK_ABORTED' });
    assert.deepEqual(f.calls.commits, []);
    assert.equal(f.calls.releases, 1);
  }
});

test('Unowned and oversized deliveries cannot enter user code or commit', async () => {
  for (const scenario of ['lost', 'revoked', 'unassigned', 'oversized']) {
    let count = 0;
    const f = await fixture(async () => {
      count++;
    });
    if (scenario !== 'unassigned') await f.assign(1, [partition], scenario === 'lost');
    if (scenario === 'revoked') await f.assign(2);
    const code = scenario === 'oversized' ? 'EK_KAFKA_CONSUME' : 'EK_KAFKA_REBALANCE';
    await assert.rejects(f.send('1', { key: Buffer.alloc(10), value: Buffer.alloc(10) }), { code });
    await assert.rejects(f.subscription.shutdown(), { code });
    assert.equal(count, 0);
    assert.deepEqual(f.calls.commits, []);
    assert.equal(f.calls.releases, 1);
  }
});

test('Handler failure, a returned value and offset overflow leave the record uncommitted', async () => {
  for (const scenario of ['throw', 'return', 'overflow']) {
    const f = await fixture(async () => {
      if (scenario === 'throw') throw new Error('Rejected record');
      if (scenario === 'return') return false as never;
    });
    f.state.read = async () => [{ ...partition, offset: null }];
    await f.assign();
    const code = scenario === 'overflow' ? 'EK_KAFKA_OFFSET' : 'EK_KAFKA_CONSUME';
    await assert.rejects(f.send('9223372036854775807', { value: null }), { code });
    await assert.rejects(f.subscription.handle.close(), { code });
    assert.deepEqual(f.calls.commits, []);
    assert.deepEqual(f.calls.faults, [code]);
    assert.equal(f.calls.releases, 1);
  }
});

test('Cancellation during offset lookup cannot restore a revoked assignment', async () => {
  const f = await fixture();
  f.state.read = async () => {
    f.controller.abort();
    return [{ ...partition, offset: '1' }];
  };
  await f.assign();
  await f.subscription.shutdown();
  await assert.rejects(f.send('1'), { code: 'EK_ABORTED' });
  assert.deepEqual(f.calls.commits, []);
  assert.equal(f.calls.releases, 1);
});

test('Disconnect retries must settle before releasing ownership', async () => {
  for (const permanent of [false, true]) {
    const f = await fixture();
    f.state.disconnect = async () => {
      if (permanent || f.calls.disconnects === 1) throw new Error('Disconnect unavailable');
    };
    await assert.rejects(f.subscription.handle.close({ signal: AbortSignal.abort() }), {
      code: 'EK_ABORTED',
    });
    assert.equal(f.calls.disconnects, 0);
    if (permanent) await assert.rejects(f.subscription.handle.close());
    else await f.subscription.handle.close();
    assert.equal(f.calls.disconnects, 2);
    assert.equal(f.calls.releases, permanent ? 0 : 1);
    assert.deepEqual(f.calls.faults, permanent ? ['EK_KAFKA_CONSUME'] : []);
  }
});
