// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { nativeMariadbQuery, verifyMariadbQuery } from '../mariadb-query-workload.mjs';

import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test(
  'Native MariaDB comparison verifies the healthy fixture before rejecting its wrong-SAN peer',
  { timeout: 15000 },
  async () => {
    assert.equal(process.env.ARKENIVA_MARIADB_DISPOSABLE, '1');
    assert.ok(process.env.ARKENIVA_MARIADB_WRONG_SAN_URL);
    const fixture = {
      url: process.env.ARKENIVA_MARIADB_URL,
      marker: 'owned-native-mariadb-test',
      exact: '9007199254740993',
    };
    const healthy = await nativeMariadbQuery(fixture);
    try {
      await verifyMariadbQuery(healthy, fixture);
    } finally {
      await healthy.close();
    }
    await assert.rejects(
      nativeMariadbQuery({ ...fixture, url: process.env.ARKENIVA_MARIADB_WRONG_SAN_URL }),
    );
  },
);

test(
  'Four MariaDB profiles verify actual prepared queries, native bigint, bounded samples and drained native pools',
  { timeout: 45000 },
  async () => {
    const requested = process.env.ARKENIVA_MARIADB_QUERY_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-mariadb-query-harness-'))
          : undefined,
      directory = requested ?? temporary;
    const script = fileURLToPath(new URL('../mariadb-query.mjs', import.meta.url));
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      for (const mode of ['--verify', '--smoke']) {
        const output = join(directory, mode.slice(2));
        await promisify(execFile)(process.execPath, [script, mode, output], {
          timeout: 30000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8');
        const report = JSON.parse(encoded);
        assert.equal(report.measured, false);
        assert.equal(report.timed, mode === '--smoke');
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), mode === '--smoke');
        assert.doesNotMatch(encoded, /owned-mariadb-private-value|9007199254740993|127\.0\.0\.1/);
        for (const row of report.records) {
          assert.match(row.verification.serverVersion, /^12\.3\.3-MariaDB/);
          assert.equal(row.verification.actualPreparedRowVerified, true);
          assert.equal(row.verification.repeatedBindVerified, true);
          assert.equal(row.verification.exactNativeBigintVerified, true);
          assert.equal(row.completion.nativePoolDrained, true);
          assert.equal(row.completion.exactNativeBigintPreserved, true);
          assert.ok(row.completion.poolConnections >= 1 && row.completion.poolConnections <= 2);
          assert.equal(row.records.length, mode === '--smoke' ? 1 : 0);
          if (mode === '--verify') {
            assert.equal(row.resource, null);
            assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
          } else checkCoordinatorResource(row.coordinatorResource);
          assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
          if (row.quality) assert.ok(row.quality.metricSeries > 0);
          for (const operation of row.records) {
            assert.equal(operation.operation, 'queryOne');
            assert.ok(operation.sampleCount >= 100);
            for (const value of Object.values(operation.latencyNanoseconds))
              assert.ok(Number.isFinite(value) && value >= 0);
          }
        }
      }
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, '--verify', join(directory, 'untrusted')], {
          env: { ...process.env, ARKENIVA_MARIADB_URL: process.env.ARKENIVA_MARIADB_WRONG_SAN_URL },
          timeout: 15000,
          maxBuffer: 1048576,
        }),
      );
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);
