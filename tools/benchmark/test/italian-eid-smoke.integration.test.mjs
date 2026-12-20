// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { assertItalianEidEvidence } from '../italian-eid-sustained.mjs';

for (const system of ['spid', 'cie'])
  test(
    `Actual ${system} smoke reconciles one-use OIDC ceremonies and separate parent coordinator observations`,
    { timeout: 145000, skip: process.env.ARKENIVA_EID_BENCHMARK_DISPOSABLE !== '1' },
    async () => {
      const requested = process.env.ARKENIVA_EID_SMOKE_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'arkenivajs-eid-smoke-'))
            : undefined,
        directory = requested === undefined ? temporary : join(requested, system);
      try {
        if (requested !== undefined) {
          assert.ok(
            typeof requested === 'string' &&
              requested.length > 0 &&
              resolve(requested) === requested,
          );
          const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
          assert.ok(requested !== root && !requested.startsWith(root + sep));
          await mkdir(directory, { mode: 0o700 });
        }
        const output = join(directory, 'smoke');
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../italian-eid.mjs', import.meta.url)),
            '--smoke',
            system + '-oidc',
            output,
          ],
          { timeout: 140000, maxBuffer: 1048576 },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          observed = JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8'));
        assert.equal(report.measured, false);
        assert.equal(report.timed, true);
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.equal(report.sampleCount, 400);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        assertItalianEidEvidence(report, [
          'owned-canonical-subject',
          'owned-upstream-subject',
          'owned-tenant',
        ]);
        assert.match(report.sourceFilesSha256['coordinator-resources.mjs'], /^[a-f0-9]{64}$/);
        assert.match(report.sourceFilesSha256['gc-observer.mjs'], /^[a-f0-9]{64}$/);
        for (const row of report.records) {
          checkCoordinatorResource(row.coordinatorResource);
          assert.equal(row.verification.singleUseCallback, true);
          assert.equal(row.verification.nativeProtocol, true);
          assert.equal(row.verification.canonicalFrameworkIdentity, row.mode !== 'BASELINE');
          assert.equal(row.verification.currentSignedFederationChecked, row.mode !== 'BASELINE');
          assert.equal(row.verification.policyEquivalentBaseline, false);
          assert.equal(row.records.length, 1);
          const record = row.records[0];
          assert.equal(record.operation, 'authenticate');
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          assertRawLatencySamples(record);
          assert.deepEqual(row.completion, {
            completedMeasuredCeremonies: 100,
            warmupCeremonies: 20,
            actualTokenResponses: 120,
            actualUserInfoResponses: 120,
            stateProvider: 'bounded-test-memory',
            durableStateMeasured: false,
            policyEquivalentBaseline: false,
          });
          if (row.quality) {
            for (const name of [
              'spansStarted',
              'spansEnded',
              'activeSpans',
              'pendingSpans',
              'droppedSpans',
              'droppedMetrics',
              'exportFailures',
            ])
              assert.equal(row.quality[name], 0);
            assert.ok(row.quality.metricSeries > 0);
          }
        }
        for (const name of [
          'signedRequests',
          'tokenRequests',
          'acceptedTokens',
          'userInfoRequests',
        ])
          assert.equal(observed[name], 484);
        assert.equal(observed.canonicalTokens, 363);
        for (const name of ['pendingCodes', 'activeRequests', 'providerFailures'])
          assert.equal(observed[name], 0);
        assert.equal(observed.parentIssuerResources, null);
        assert.equal(observed.parentProviderResources, null);
        assert.equal(observed.parentPkiResources, null);
        assert.equal(observed.releaseGate, false);
      } finally {
        if (temporary) await rm(directory, { recursive: true, force: true });
      }
    },
  );
