// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyMfaOffers } from '../mfa-load-policy.mjs';

test(
  'Fixed-offer MFA retains complete durable TOTP, native browser and challenge profiles',
  { timeout: 240000, skip: process.env.ARKENIVA_MFA_OFFERED_DISPOSABLE !== '1' },
  async (t) => {
    assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
    assert.equal(process.env.ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE, '1');
    const requested = process.env.ARKENIVA_MFA_OFFERED_TEST_DIRECTORY;
    const temporary =
      requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-mfa-offered-')) : undefined;
    const output = requested ?? join(temporary, 'reports');
    assert.equal(resolve(output), output);
    const root = await realpath(fileURLToPath(new URL('../../../', import.meta.url)));
    const parent = await realpath(dirname(output));
    assert.ok(parent !== root && !parent.startsWith(root + sep));
    await assert.rejects(stat(output), { code: 'ENOENT' });
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../mfa.mjs', import.meta.url)),
          '--offered-smoke',
          '--rate',
          '5',
          '--output',
          output,
        ],
        { timeout: 220000, maxBuffer: 65536 },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.configuration.full, false);
      assert.equal(report.configuration.fixedOfferedLoadValidated, true);
      assert.equal(report.configuration.offeredRatePerSecond, 5);
      assert.equal(report.configuration.offeredWindowSeconds, 4);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.collector.failedWrites, 0);
      assert.ok(report.collector.received > 0);
      assert.equal(report.results.length, 4);
      assert.deepEqual(
        report.results.map((r) => r.mode).sort(),
        ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].sort(),
      );
      for (const profile of report.results) {
        assert.equal(profile.privacy.leaks, 0);
        assert.equal(profile.records.length, 3);
        for (const record of profile.records) {
          qualifyMfaOffers(record.loadProfile, 5);
          assert.equal(record.loadProfile.offeredOpsPerSecond, 5);
          assert.equal(
            record.loadProfile.schedulingModel,
            'fixed-offers-no-queue-preparation-and-verification',
          );
          assert.equal(record.sampleCount, 20);
          assert.equal(record.warmupCount, 2);
          assert.equal(record.rawLatencyMs.length, 20);
          assert.equal(record.errors, 0);
          assert.ok(record.elapsedMs >= 4000);
          const saved = JSON.parse(
            await readFile(
              join(
                output,
                profile.mode.toLowerCase(),
                record.scenarioId + '-offered-observations.json',
              ),
              'utf8',
            ),
          );
          assert.equal(saved.validation, 'UNVERIFIED');
          assert.equal(saved.releaseGate, false);
          assert.deepEqual(saved.rawLatencyMs, record.rawLatencyMs);
          assert.deepEqual(saved.loadProfile, record.loadProfile);
        }
        for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
          assert.equal(profile.telemetry[key], 0);
        assert.equal(profile.meter.dropped, 0);
        assert.equal(profile.meter.failedExports, 0);
      }
      t.diagnostic(
        JSON.stringify({
          profiles: 4,
          scenarioProfiles: 12,
          rawVerificationSamples: 240,
          offeredOperations: 240,
          schedulingDrops: 0,
          saturationDrops: 0,
          errors: 0,
          releaseGate: false,
        }),
      );
    } finally {
      // Explicit external evidence remains available even after a failing assertion.
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);
