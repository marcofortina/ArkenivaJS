// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  graphqlDepthCorpus,
  assertDepthDenial,
  graphqlDepthWorkload,
} from '../graphql-depth-workload.mjs';

test('Depth comparison validates its backend before reading any fixture input', () => {
  let reads = 0;
  const forbidden = new Proxy(
    {},
    {
      get() {
        reads++;
        throw new Error('Forbidden fixture read');
      },
    },
  );
  for (const backend of [undefined, 'unknown', {}, 'NATIVE'])
    assert.throws(() => graphqlDepthCorpus(forbidden, backend));
  assert.equal(reads, 0);
});

test('Depth evidence refuses generic provider failures and different validation errors', () => {
  const framework = {
      status: 400,
      body: { errors: [{ extensions: { code: 'EK_GQL_COMPLEXITY' } }] },
    },
    native = {
      status: 400,
      body: {
        errors: [{ message: '`DepthBudget query depth (6) exceeds the query depth limit of 4`' }],
      },
    };
  assertDepthDenial(framework, 'framework');
  assertDepthDenial(native, 'native');
  for (const [response, backend] of [
    [{ ...framework, status: 500 }, 'framework'],
    [
      { ...framework, body: { data: { customer: {} }, errors: framework.body.errors } },
      'framework',
    ],
    [
      { status: 400, body: { errors: [{ extensions: { code: 'EK_BACKEND_UNAVAILABLE' } }] } },
      'framework',
    ],
    [
      { status: 400, body: { errors: [{ extensions: { code: 'EK_GQL_VALIDATION' } }] } },
      'framework',
    ],
    [{ status: 400, body: { errors: [] } }, 'framework'],
    [{ status: 400, body: { errors: [{ message: 'Provider unavailable' }] } }, 'native'],
    [
      {
        status: 400,
        body: {
          errors: [{ message: '`DepthBudget query depth (4) exceeds the query depth limit of 4`' }],
        },
      },
      'native',
    ],
    [
      {
        status: 400,
        body: {
          errors: [
            { message: '`DepthBudget query depth (99) exceeds the query depth limit of 4`' },
          ],
        },
      },
      'native',
    ],
    [native, 'framework'],
    [framework, 'native'],
    [native, 'unknown'],
  ])
    assert.throws(() => assertDepthDenial(response, backend));
});

test('An unverified service cannot prepare a measured depth callback', () => {
  assert.throws(() => graphqlDepthWorkload({}, {}), /Verify the actual depth guard/);
});

test('Unmarked depth smoke and unsupported full campaigns allocate no output', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-depth-refused-'));
  try {
    for (const flag of ['--full', '--smoke'])
      await assert.rejects(
        promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../graphql-depth.mjs', import.meta.url)),
            flag,
            join(directory, 'forbidden'),
          ],
          {
            timeout: 5000,
            maxBuffer: 65536,
            env: { ...process.env, ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE: '0' },
          },
        ),
      );
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
