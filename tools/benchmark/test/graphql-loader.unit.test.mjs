// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  assertLoaderSchema,
  graphqlLoaderCorpus,
  loaderPage,
} from '../graphql-loader-workload.mjs';
import { graphqlLoaderWindow } from '../graphql-loader-window-workload.mjs';

test('Loader schema and pages refuse unsafe coercion and unbounded SQL input', () => {
  let reads = 0;
  const hostile = {
    toString() {
      reads++;
      throw new Error('Forbidden coercion');
    },
  };
  assertLoaderSchema('gql_loader_' + 'a'.repeat(24));
  for (const value of [
    hostile,
    undefined,
    'public',
    'gql_loader_' + 'a'.repeat(25),
    'gql_loader_x;--',
  ])
    assert.throws(() => assertLoaderSchema(value));
  for (const value of [hostile, undefined, NaN, Infinity, 0, -1, 101, 1.5, '1'])
    assert.throws(
      () => loaderPage(value),
      (error) => error.extensions.code === 'EK_GQL_COMPLEXITY',
    );
  assert.equal(loaderPage(1), 1);
  assert.equal(loaderPage(100), 100);
  assert.equal(reads, 0);
});

test('Loader refuses an unknown backend before reading any authority or preparing a window', () => {
  let reads = 0;
  const hostile = new Proxy(
    {},
    {
      get() {
        reads++;
        throw new Error('Forbidden fixture read');
      },
    },
  );
  for (const backend of [undefined, 'unknown', {}, 'NATIVE'])
    assert.throws(() => graphqlLoaderCorpus(hostile, backend));
  assert.equal(reads, 0);
  assert.throws(() => graphqlLoaderWindow({}, {}), /Verify the actual PostgreSQL loader/);
});

test('Invalid loader plans and missing disposable consent allocate no output', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-loader-invalid-')),
    script = fileURLToPath(new URL('../graphql-loader.mjs', import.meta.url)),
    base = [
      '--sustained-smoke',
      '--operation',
      'nested-loader100',
      '--rate',
      '1',
      '--batch',
      '1',
      '--output',
      join(directory, 'forbidden'),
    ];
  try {
    for (const [index, value] of [
      [0, '--full'],
      [2, 'unknown'],
      [4, '01'],
      [4, '2'],
      [6, '2'],
      [8, 'relative'],
    ]) {
      const args = [...base];
      args[index] = value;
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, ...args], {
          timeout: 5000,
          maxBuffer: 65536,
          env: {
            ...process.env,
            ARKENIVA_POSTGRES_DISPOSABLE: '1',
            ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE: '1',
            ARKENIVA_POSTGRES_URL: 'unused',
          },
        }),
      );
    }
    for (const missing of ['ARKENIVA_POSTGRES_DISPOSABLE', 'ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE'])
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, ...base], {
          timeout: 5000,
          maxBuffer: 65536,
          env: {
            ...process.env,
            ARKENIVA_POSTGRES_DISPOSABLE: '1',
            ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE: '1',
            [missing]: '0',
          },
        }),
      );
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
