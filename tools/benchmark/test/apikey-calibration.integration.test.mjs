// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { constants } from 'node:fs';
import { mkdtemp, readFile, rm, mkdir, realpath, readdir, lstat, copyFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, basename, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  parseApiKeyCalibrationArguments,
  qualifyApiKeyCalibrationCandidate,
} from '../apikey-calibration-policy.mjs';

test(
  'Declared API-key calibration retains complete provider-backed candidates and rejected-load evidence',
  {
    timeout: 900000,
    skip: process.env.ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE !== '1',
  },
  async () => {
    assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-key-calibration-real-'));
    try {
      const output = join(directory, 'out'),
        rates = process.env.ARKENIVA_APIKEY_CALIBRATION_TEST_RATES ?? '5,10,25';
      const args = ['--rates', rates, '--output', output],
        plan = parseApiKeyCalibrationArguments(args);
      let executionFailure;
      try {
        await promisify(execFile)(
          process.execPath,
          [fileURLToPath(new URL('../apikey-calibration.mjs', import.meta.url)), ...args],
          { timeout: 850000, maxBuffer: 65536 },
        );
      } catch (error) {
        executionFailure = error;
      }
      // Preserve bounded owned JSON before validation, including rejected or failed candidates.
      const requested = process.env.ARKENIVA_APIKEY_CALIBRATION_TEST_EVIDENCE_DIRECTORY;
      if (requested !== undefined) {
        assert.equal(resolve(requested), requested);
        const retained = resolve(await realpath(dirname(requested)), basename(requested)),
          root = await realpath(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(retained, { mode: 0o700 });
        let files = 0,
          bytes = 0;
        const copy = async (source, target, depth) => {
          assert.ok(depth <= 1);
          for (const entry of await readdir(source, { withFileTypes: true })) {
            const from = join(source, entry.name),
              to = join(target, entry.name),
              info = await lstat(from);
            assert.equal(info.isSymbolicLink(), false);
            if (entry.isDirectory()) {
              assert.match(entry.name, /^rate-(?:[1-9]|1[0-9]|2[0-5])$/);
              await mkdir(to, { mode: 0o700 });
              await copy(from, to, depth + 1);
            } else {
              assert.ok(
                info.isFile() &&
                  info.nlink === 1 &&
                  info.size <= 1048576 &&
                  (info.mode & 0o777) === 0o600,
              );
              if (process.getuid) assert.equal(info.uid, process.getuid());
              assert.match(
                entry.name,
                /^(?:plan|report|failure|(?:baseline|framework|standard|detailed)-observations)\.json$/,
              );
              assert.ok(++files <= 40 && (bytes += info.size) <= 16777216);
              await copyFile(from, to, constants.COPYFILE_EXCL);
            }
          }
        };
        await copy(output, retained, 0);
      }
      if (executionFailure) throw executionFailure;
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      const declared = JSON.parse(await readFile(join(output, 'plan.json'), 'utf8'));
      assert.equal(report.status, 'CALIBRATION_OBSERVATIONS');
      assert.equal(report.completed, true);
      assert.deepEqual(report.declaredRates, plan.rates);
      assert.deepEqual(
        report.candidates.map((candidate) => candidate.rate),
        plan.rates,
      );
      assert.deepEqual(declared.rates, plan.rates);
      assert.equal(declared.declaredBeforeExecution, true);
      assert.deepEqual(report.sourceFilesSha256, declared.sourceFilesSha256);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.historicalOriginal25RateResultsReclassified, false);
      const accepted = [];
      for (const candidate of report.candidates) {
        const path = join(output, 'rate-' + candidate.rate);
        if (candidate.qualified) {
          const actual = JSON.parse(await readFile(join(path, 'report.json'), 'utf8'));
          qualifyApiKeyCalibrationCandidate(actual, candidate.rate);
          assert.equal(actual.sourceCommit, report.sourceCommit);
          assert.equal(actual.workingTreeDirty, report.workingTreeDirty);
          for (const [file, digest] of Object.entries(actual.sourceFilesSha256))
            assert.equal(report.sourceFilesSha256[file], digest);
          accepted.push(candidate.rate);
        } else {
          assert.equal(candidate.reason, 'offered-load');
          const failure = JSON.parse(await readFile(join(path, 'failure.json'), 'utf8'));
          assert.equal(failure.record.errors, 0);
          assert.equal(failure.record.offeredRatePerSecond, candidate.rate);
          assert.equal(
            failure.record.completedOperations +
              failure.record.saturationDrops +
              failure.record.schedulingDrops,
            50,
          );
          assert.ok(failure.record.saturationDrops + failure.record.schedulingDrops > 0);
        }
        const snapshots = (await readdir(path)).filter((name) =>
          name.endsWith('-observations.json'),
        );
        assert.ok(snapshots.length >= 1 && snapshots.length <= 4);
        for (const file of snapshots) {
          const snapshot = JSON.parse(await readFile(join(path, file), 'utf8'));
          assert.equal(snapshot.validation, 'UNVERIFIED');
          assert.equal(snapshot.releaseGate, false);
        }
      }
      assert.ok(accepted.length > 0);
      assert.equal(report.selectedCommonRate, Math.max(...accepted));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
