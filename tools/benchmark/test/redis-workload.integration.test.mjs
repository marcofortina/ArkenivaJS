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
import { randomBytes } from 'node:crypto';
import { nativeRedis } from '../redis-workload.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test(
  'Native Redis comparison rejects the healthy wrong-SAN fixture without changing TLS policy',
  { timeout: 10000 },
  async () => {
    assert.equal(process.env.ARKENIVA_REDIS_DISPOSABLE, '1');
    assert.ok(process.env.ARKENIVA_REDIS_WRONG_SAN_URL);
    const fixture = {
      url: process.env.ARKENIVA_REDIS_URL,
      namespace: 'redis-comparison:' + randomBytes(16).toString('hex') + ':',
      marker: 'owned-native-redis-test-value',
    };
    const healthy = await nativeRedis(fixture);
    try {
      assert.equal(await healthy.inspect().ping(), 'PONG');
    } finally {
      await healthy.close();
    }
    await assert.rejects(
      nativeRedis({ ...fixture, url: process.env.ARKENIVA_REDIS_WRONG_SAN_URL }),
    );
  },
);

test(
  'Four Redis profiles verify actual portable operations, observed pubsub, sampled roundtrips and exact cleanup',
  { timeout: 30000 },
  async () => {
    const requested = process.env.ARKENIVA_REDIS_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-redis-harness-'))
          : undefined,
      directory = requested ?? temporary,
      script = fileURLToPath(new URL('../redis.mjs', import.meta.url));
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
          timeout: 25000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        const protocol = JSON.parse(
          await readFile(join(output, 'protocol-observation.json'), 'utf8'),
        );
        assert.equal(report.measured, false);
        assert.equal(report.timed, mode === '--smoke');
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.deepEqual(protocol, { ownedKeysRemaining: 0, releaseGate: false });
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), mode === '--smoke');
        assert.doesNotMatch(encoded, /owned-redis-private-value|redis-comparison:|127\.0\.0\.1/);
        for (const row of report.records) {
          assert.deepEqual(row.verification, {
            utf8AndBomPreserved: true,
            nxOutcomes: [true, false],
            nativeTtlAndExpiryVerified: true,
            counterStateVerified: true,
            deleteCounts: [2, 0],
            actualSubscriberObserved: true,
          });
          assert.equal(row.records.length, mode === '--smoke' ? 1 : 0);
          assert.equal(row.completion.nativeCounterVerified, true);
          if (mode === '--verify') {
            assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
            assert.equal(row.resource, null);
            assert.equal(row.completion.acknowledgedRoundtrips, 0);
          } else {
            checkCoordinatorResource(row.coordinatorResource);
            assert.ok(row.completion.acknowledgedRoundtrips >= 120);
          }
          assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
          if (row.quality) assert.ok(row.quality.metricSeries > 0);
          for (const operation of row.records) {
            assert.equal(operation.operation, 'roundtrip');
            assert.ok(operation.sampleCount >= 100);
            for (const value of Object.values(operation.latencyNanoseconds))
              assert.ok(Number.isFinite(value) && value >= 0);
          }
        }
      }
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, '--verify', join(directory, 'untrusted')], {
          env: { ...process.env, ARKENIVA_REDIS_URL: process.env.ARKENIVA_REDIS_WRONG_SAN_URL },
          timeout: 10000,
          maxBuffer: 1048576,
        }),
      );
    } finally {
      if (temporary) await rm(directory, { recursive: true, force: true });
    }
  },
);
