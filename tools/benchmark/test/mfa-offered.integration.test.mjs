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
import { mfaPlan, qualifyMfaOffers } from '../mfa-load-policy.mjs';

const sustained = process.env.ARKENIVA_MFA_OFFERED_SUSTAINED === '1';
const seconds = sustained ? 180 : 4;
const scenario = process.env.ARKENIVA_MFA_OFFERED_TEST_SCENARIO ?? 'totp.verify';

test(
  'Fixed-offer MFA retains complete durable TOTP, native browser and challenge profiles',
  {
    timeout: sustained ? 1200000 : 240000,
    skip: process.env.ARKENIVA_MFA_OFFERED_DISPOSABLE !== '1',
  },
  async (t) => {
    assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
    assert.equal(process.env.ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE, '1');
    if (sustained)
      assert.ok(['totp.verify', 'webauthn.verify', 'challenge.store'].includes(scenario));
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
      const args = sustained
        ? ['--offered-measure', '--rate', '2', '--scenario', scenario, '--output', output]
        : [
            '--offered-smoke',
            '--rate',
            process.env.ARKENIVA_MFA_OFFERED_TEST_RATE ?? '5',
            '--output',
            output,
          ];
      const { offeredRate: rate } = mfaPlan(args);
      await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../mfa.mjs', import.meta.url)), ...args],
        { timeout: sustained ? 1100000 : 220000, maxBuffer: 65536 },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.configuration.full, sustained);
      assert.equal(report.configuration.fixedOfferedLoadValidated, true);
      assert.equal(report.configuration.offeredRatePerSecond, rate);
      assert.equal(report.configuration.offeredWindowSeconds, seconds);
      assert.equal(
        report.classification,
        sustained ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      );
      assert.equal(report.measured, sustained);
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
        assert.equal(profile.records.length, sustained ? 1 : 3);
        for (const record of profile.records) {
          qualifyMfaOffers(record.loadProfile, rate, seconds);
          assert.equal(record.loadProfile.offeredOpsPerSecond, rate);
          assert.equal(
            record.loadProfile.schedulingModel,
            'fixed-offers-no-queue-preparation-and-verification',
          );
          assert.equal(record.sampleCount, rate * seconds);
          assert.equal(record.warmupCount, sustained ? rate * 60 : 2);
          assert.equal(record.rawLatencyMs.length, rate * seconds);
          assert.equal(record.errors, 0);
          assert.ok(record.elapsedMs >= seconds * 1000);
          if (sustained) {
            assert.equal(record.scenarioId, scenario);
            assert.equal(report.configuration.scenario, scenario);
            assert.equal(report.configuration.offeredWarmupSeconds, 60);
            assert.ok(record.warmupElapsedMs >= 60000);
            const warmup = JSON.parse(
              await readFile(
                join(
                  output,
                  profile.mode.toLowerCase(),
                  record.scenarioId + '-offered-warmup-observations.json',
                ),
                'utf8',
              ),
            );
            assert.equal(warmup.validation, 'UNVERIFIED');
            assert.equal(warmup.releaseGate, false);
            qualifyMfaOffers(warmup, rate, 60);
          }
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
          scenarioProfiles: sustained ? 4 : 12,
          rawVerificationSamples: (sustained ? 4 : 12) * rate * seconds,
          offeredOperations: (sustained ? 4 : 12) * rate * seconds,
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
