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
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

for (const [component, operation] of [
  ['health', 'ready'],
  ['diagnostics', 'snapshot'],
]) {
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
            { timeout: 5000, maxBuffer: 65536 },
          ),
        );
        await assert.rejects(stat(output), { code: 'ENOENT' });
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  test(
    `Actual ${component} windows validate every offered result`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_FOUNDATION_SUSTAINED_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_FOUNDATION_SUSTAINED_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'ak-foundation-window-'))
            : undefined,
        output = join(requested ?? temporary, component);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)),
            '--sustained-smoke',
            '--operation',
            operation,
            '--rate',
            '5',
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
        assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
        assert.equal(report.records.length, 4);
        assert.doesNotMatch(encoded, /owned-health-probe-value|http:\/\/127\.0\.0\.1/);
        if (component === 'health') {
          const protocol = JSON.parse(
            await readFile(join(output, 'protocol-observation.json'), 'utf8'),
          );
          assert.equal(protocol.completedProbeRequests, 99);
          assert.equal(protocol.expectedProbeRequests, 99);
          assert.equal(protocol.failedProbeRequests, 4);
          assert.equal(protocol.readinessChanges, 8);
          assert.equal(protocol.dependencyRestored, true);
          assert.equal(protocol.validation, 'UNVERIFIED');
          assert.equal(protocol.releaseGate, false);
          assert.ok(report.collector.receivedBodies >= 2);
        } else assert.equal(report.collector.receivedBodies, 0);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          if (component === 'health') assert.equal(profile.verification.livenessIndependent, true);
          else {
            assert.equal(profile.verification.checkedSnapshots, 20);
            assert.equal(profile.verification.nativeCpuBoundsVerified, true);
            assert.equal(profile.verification.processScopeOnly, true);
          }
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 10);
          assert.equal(record.warmupHelperCalls, 5);
          qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 1, seconds: 2 });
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
            qualifyPureBatchOffers(saved.load, { rate: 5, batchSize: 1, seconds });
          }
        }
        t.diagnostic(
          JSON.stringify({
            component,
            operation,
            profiles: 4,
            steadyCalls: 40,
            warmupCalls: 20,
            actualHttpProbes: component === 'health' ? 99 : 0,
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
