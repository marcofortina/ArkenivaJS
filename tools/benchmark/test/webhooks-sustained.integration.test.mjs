// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { webhooksFunctionalProbeRate } from '../webhooks-probe-policy.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

for (const [component, operation] of [['webhooks', 'sign-and-durable-verify']]) {
  if (operation === 'sign-and-durable-verify')
    test(`Malformed ${component} windows fail before output allocation`, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-foundation-window-invalid-')),
        output = join(directory, 'reports'),
        base = [
          '--sustained-smoke',
          '--operation',
          operation,
          '--rate',
          '5',
          '--batch',
          '1',
          '--output',
          output,
        ];
      try {
        for (const [index, value] of [
          [2, 'unknown'],
          [4, '05'],
          [6, '2'],
          [8, 'relative'],
        ]) {
          const args = [...base];
          args[index] = value;
          await assert.rejects(
            promisify(execFile)(
              process.execPath,
              [fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)), ...args],
              {
                timeout: 5000,
                maxBuffer: 65536,
                env: { ...process.env, ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE: '1' },
              },
            ),
          );
          await assert.rejects(stat(output), { code: 'ENOENT' });
        }
        await assert.rejects(
          promisify(execFile)(
            process.execPath,
            [fileURLToPath(new URL('../webhooks.mjs', import.meta.url)), ...base],
            {
              timeout: 5000,
              maxBuffer: 65536,
              env: { ...process.env, ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE: '0' },
            },
          ),
        );
        await assert.rejects(stat(output), { code: 'ENOENT' });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });

  test(
    `Actual ${component} ${operation} windows validate every offered result`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE !== '1',
    },
    async (t) => {
      const rate = webhooksFunctionalProbeRate(process.env.ARKENIVA_WEBHOOKS_WINDOW_TEST_RATE),
        requested = process.env.ARKENIVA_WEBHOOKS_WINDOW_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'ak-foundation-window-'))
            : undefined,
        output = join(requested ?? temporary, operation);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)),
            '--sustained-smoke',
            '--operation',
            operation,
            '--rate',
            String(rate),
            '--batch',
            '1',
            '--output',
            output,
          ],
          { timeout: 80000, maxBuffer: 65536 },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.equal(report.records.length, 4);
        assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
        assert.doesNotMatch(
          encoded,
          /owned-webhook-private-payload|owned-comparison-tenant|owned-receiver|127\.0\.0\.1/,
        );
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.resourceProfile, 'sustained');
        assert.equal(report.profileTimeoutMs, 30000);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          assert.equal(profile.verification.nativeSignatureMatched, true);
          assert.equal(profile.verification.unchangedBytesVerified, true);
          assert.equal(profile.verification.reserializedBodyRejected, true);
          assert.equal(profile.verification.replayRejected, true);
          const result = profile.completion;
          assert.equal(result.actualPairedCallbacks, 3 * rate);
          assert.equal(result.successfulPairedVerifications, 3 * rate);
          assert.equal(result.checkedPairedResults, 3 * rate);
          assert.equal(result.finalReplayDenials, 1);
          assert.equal(result.expectedAcceptedClaims, 3 * rate + 1);
          assert.equal(result.activeCallbacks, 0);
          assert.equal(result.retainedReplayReceiptsAfterCompletion, 0);
          const resource = profile.processTreeResource;
          assert.equal(resource.allChildrenWaited, true);
          assert.equal(resource.remainingOwnedProcesses, 0);
          assert.equal(resource.scope, 'whole-supervised-lifecycle');
          assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
          assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
          assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
          assert.ok(resource.observedProcessCount >= 2);
          assert.ok(resource.userCpuSeconds + resource.systemCpuSeconds > 0);
          const lifecycle = JSON.parse(
            await readFile(
              join(output, profile.mode.toLowerCase(), 'lifecycle-observations.json'),
              'utf8',
            ),
          );
          assert.equal(lifecycle.validation, 'UNVERIFIED');
          assert.equal(lifecycle.workerReportedOk, true);
          assert.equal(lifecycle.releaseGate, false);
          assert.deepEqual(lifecycle.resource, resource);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 2 * rate);
          assert.equal(record.warmupHelperCalls, rate);
          qualifyPureBatchOffers(record.loadProfile, { rate, batchSize: 1, seconds: 2 });
          for (const [phase, seconds] of [
            ['warmup', 1],
            ['steady', 2],
          ]) {
            const saved = JSON.parse(
              await readFile(
                join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
                'utf8',
              ),
            );
            assert.equal(saved.validation, 'UNVERIFIED');
            assert.equal(saved.releaseGate, false);
            qualifyPureBatchOffers(saved.load, { rate, batchSize: 1, seconds });
          }
        }
        const durable = JSON.parse(
          await readFile(join(output, 'durable-observation.json'), 'utf8'),
        );
        assert.equal(durable.persistedClaims, 4 * (3 * rate + 1));
        assert.equal(durable.actualPairedCallbacks, 12 * rate);
        assert.equal(durable.successfulPairedVerifications, 12 * rate);
        assert.equal(durable.finalReplayDenials, 4);
        for (const [field, resultField] of [
          ['claimAttempts', 'expectedClaimAttempts'],
          ['authorizations', 'expectedAuthorizations'],
          ['secretReads', 'expectedSecretReads'],
        ])
          assert.equal(
            durable[field],
            report.records.reduce((n, p) => n + p.completion[resultField], 0),
          );
        assert.equal(durable.postgresTlsVerified, true);
        assert.ok(['TLSv1.2', 'TLSv1.3'].includes(durable.postgresTlsVersion));
        assert.equal(durable.validation, 'UNVERIFIED');
        assert.equal(durable.parentProviderResources, null);
        assert.equal(durable.postgresServerResources, null);
        assert.equal(durable.releaseGate, false);
        t.diagnostic(
          JSON.stringify({
            component,
            operation,
            profiles: 4,
            steadyCalls: 8 * rate,
            warmupCalls: 4 * rate,
            actualPairedCallbacks: 12 * rate,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
}
