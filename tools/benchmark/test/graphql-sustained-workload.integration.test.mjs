// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createGraphqlSustainedFixture } from '../graphql-sustained-fixture.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import { runGraphqlSustainedWorker } from '../graphql-sustained-worker.mjs';

assert.equal(
  process.env.ARKENIVA_POSTGRES_DISPOSABLE,
  '1',
  'GraphQL sustained integration requires an explicitly disposable PostgreSQL fixture',
);
assert.equal(typeof process.env.ARKENIVA_POSTGRES_URL, 'string');

test(
  'Four actual HTTPS GraphQL profiles verify tenant-isolated PostgreSQL batching, durable receipts, denials and real exports',
  { timeout: 120000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gqlpg-'));
    let authority, collector;
    try {
      authority = await createGraphqlSustainedFixture();
      collector = await createGraphqlSustainedCollector([
        ...authority.fixture.tokens,
        authority.fixture.readOnlyToken,
        authority.fixture.invalidToken,
        authority.fixture.databaseUrl,
        'private-order-',
        'owned-private-note',
      ]);
      for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
        const profile = join(directory, mode.toLowerCase());
        await mkdir(profile, { mode: 0o700 });
        const before = await authority.observe();
        await collector.begin(profile);
        const result = await runGraphqlSustainedWorker({
          fixture: authority.fixture,
          mode,
          protocol: 'https',
          directory: profile,
          collector: collector.endpoint,
          scenario: 'nested-loader',
          rate: 2,
          concurrency: 1,
          warmupSeconds: 0,
          measuredSeconds: 0,
          rawPath: join(profile, 'latency.jsonl'),
        });
        const exported = await collector.end(),
          after = await authority.observe();
        assert.equal(result.ok, true, JSON.stringify(result.report));
        assert.equal(result.report.resource, null);
        assert.equal(result.report.verification.actualHundredParentSqlStatements, 2);
        assert.equal(result.report.verification.depthDeniedBeforeResolversAndSql, true);
        assert.equal(after.receipts - before.receipts, 2);
        assert.equal(exported.failures, 0);
        if (['STANDARD', 'DETAILED'].includes(mode)) {
          assert.ok(exported.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
          assert.ok(result.report.instrumentation.technical.graphqlChildren > 0);
          assert.equal(result.report.instrumentation.technical.duplicateChildByteCounters, 0);
          if (mode === 'DETAILED') assert.ok(exported.spans > 0);
        } else assert.equal(exported.receivedBodies, 0);
      }
    } finally {
      try {
        await collector?.close();
      } finally {
        try {
          await authority?.close();
        } finally {
          await rm(directory, { recursive: true, force: true });
        }
      }
    }
  },
);
