// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { runCsrfComparison } from '../csrf.mjs';

/** This runs the complete production-shaped measurement path at smoke duration, never a timing budget. */
test(
  'Actual PostgreSQL CSRF runner reconciles four supervised TLS profiles and real rejection exports',
  { timeout: 120000 },
  async () => {
    assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
    const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-csrf-measurement-')),
      output = join(parent, 'evidence');
    let accepted = false;
    try {
      const report = await runCsrfComparison(['--smoke', '--output', output, '--rates', '1']);
      assert.equal(report.profiles.length, 4);
      assert.equal(report.releaseGate, false);
      assert.equal(report.normativeProfileDuration, false);
      assert.equal(report.sufficientlyRepeated, false);
      assert.equal(report.confidenceInterval95, null);
      for (const row of report.profiles) {
        assert.equal(row.record.offeredRatePerSecond, 1);
        assert.equal(row.record.offered, 2);
        assert.equal(row.record.completed, 2);
        assert.equal(row.record.errors, 0);
        assert.equal(row.record.pending, 0);
        assert.equal(row.record.rawLatencyMs.length, 2);
        assert.equal(row.independent.actualPrimaryRevocation, true);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        if (['STANDARD', 'DETAILED'].includes(row.mode)) assert.equal(row.rejectedExports, 7);
        else assert.equal(row.collectorBytes, 0);
        const file = join(output, 'measured-' + row.mode.toLowerCase() + '-observations.json');
        assert.equal((await stat(file)).mode & 0o777, 0o600);
        const raw = JSON.parse(await readFile(file, 'utf8'));
        assert.equal(raw.validation, 'UNVERIFIED');
        assert.equal(raw.releaseGate, false);
        assert.equal(raw.report.measured.completed, 2);
      }
      assert.equal((await readdir(output)).includes('failure.json'), false);
      assert.equal(
        JSON.parse(await readFile(join(output, 'report.json'), 'utf8')).profiles.length,
        4,
      );
      accepted = true;
    } finally {
      if (accepted) await rm(parent, { recursive: true, force: true });
    }
  },
);
