// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, stat, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import {
  createGraphqlRawWriter,
  graphqlSustainedPlan,
  graphqlSustainedOffers,
} from '../graphql-sustained-policy.mjs';

test('GraphQL first-slice plans require an explicit scenario and retain normative measured duration', () => {
  const args = [
    '--measure',
    '--output',
    '/private/owned-graphql',
    '--scenario',
    'nested-loader',
    '--rate',
    '5',
    '--concurrency',
    '2',
  ];
  assert.deepEqual(graphqlSustainedPlan(args), {
    kind: 'measure',
    output: '/private/owned-graphql',
    scenario: 'nested-loader',
    protocol: 'https',
    rate: 5,
    concurrency: 2,
    warmupSeconds: 60,
    measuredSeconds: 180,
  });
  for (const [name, value] of [
    ['--rate', '0'],
    ['--rate', '51'],
    ['--concurrency', '100'],
    ['--protocol', 'http2'],
    ['--scenario', 'subscriptions'],
    ['--output', 'relative'],
  ]) {
    const index = args.indexOf(name),
      invalid = [...args];
    if (index >= 0) invalid[index + 1] = value;
    else invalid.push(name, value);
    assert.throws(() => graphqlSustainedPlan(invalid));
  }
  assert.throws(() => graphqlSustainedPlan([...args, '--rate', '5']));
  assert.throws(() => graphqlSustainedPlan(['--full', ...args.slice(1)]));
});

test('GraphQL raw observations preserve exact private bytes and refuse overflow, unknown data, existing files and symlinks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gqlraw-'));
  let writer;
  try {
    const path = join(directory, 'latency.jsonl');
    writer = await createGraphqlRawWriter(path, 128);
    const row = { index: 0, tenantIndex: 0, elapsedMs: 1.25, error: null };
    writer.append(row);
    assert.throws(() => writer.append({ ...row, secret: 'not-allowed' }));
    assert.throws(() => writer.append({ ...row, elapsedMs: NaN }));
    writer.append({ ...row, index: 1, tenantIndex: 1 });
    assert.throws(() => writer.append({ ...row, index: 2 }));
    const result = await writer.close();
    writer = undefined;
    const bytes = await readFile(path);
    assert.equal(result.count, 2);
    assert.equal(result.bytes, bytes.length);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.deepEqual(bytes.toString('utf8').trim().split('\n').map(JSON.parse), [
      row,
      { ...row, index: 1, tenantIndex: 1 },
    ]);
    await assert.rejects(createGraphqlRawWriter(path));
    const linked = join(directory, 'linked');
    await symlink(path, linked);
    await assert.rejects(createGraphqlRawWriter(linked));
    assert.deepEqual(await readFile(path), bytes);
  } finally {
    try {
      if (writer) await writer.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('GraphQL offers retain actual successes and failures without retrying work', async () => {
  let calls = 0;
  const records = [];
  const result = await graphqlSustainedOffers(
    async (_index, tenant) => {
      calls++;
      assert.ok([0, 1].includes(tenant));
      if (calls === 2) throw new Error('Owned refusal');
    },
    { rate: 2, seconds: 1, concurrency: 1 },
    { append: (row) => records.push(row) },
  );
  assert.equal(calls, 2);
  assert.equal(result.offered, 2);
  assert.equal(result.completed, 1);
  assert.equal(result.errors, 1);
  assert.equal(records.length, 2);
  assert.deepEqual(
    records.map((row) => row.error),
    [null, 'operation'],
  );
  assert.equal(result.pending, 0);
  assert.equal(result.schedulingDrops + result.saturationDrops, 0);
});

test('GraphQL concurrency saturation is visible and cannot become a hidden work queue', async () => {
  let calls = 0;
  const result = await graphqlSustainedOffers(
    async () => {
      calls++;
      await delay(1100);
    },
    { rate: 4, seconds: 1, concurrency: 1 },
  );
  assert.equal(calls, 1);
  assert.equal(result.completed, 1);
  assert.equal(result.errors, 0);
  assert.equal(result.saturationDrops + result.schedulingDrops, 3);
  assert.equal(result.pending, 0);
});

test('GraphQL raw capacity failure propagates after physical work retirement', async () => {
  let calls = 0;
  await assert.rejects(
    graphqlSustainedOffers(
      async () => {
        calls++;
      },
      { rate: 1, seconds: 1, concurrency: 1 },
      {
        append() {
          throw new Error('Owned raw capacity');
        },
      },
    ),
    /Owned raw capacity/,
  );
  assert.equal(calls, 1);
});
