// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { cryptoExpectedProviderReads } from '../crypto-selection.mjs';

for (const operation of ['hmac', 'encrypt', 'verifyEd25519'])
  test(
    `Actual crypto ${operation} retains private checked windows and exact provider reads`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_CRYPTO_SUSTAINED_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_CRYPTO_SUSTAINED_TEST_DIRECTORY,
        temporary =
          requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-crypto-window-')) : undefined,
        output = join(requested ?? temporary, operation);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../crypto.mjs', import.meta.url)),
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
        const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.sustained.operation, operation);
        assert.equal(report.profiles.length, 4);
        assert.equal(Object.keys(report.sourceFilesSha256).length, 11);
        for (const [name, digest] of Object.entries(report.sourceFilesSha256))
          assert.equal(
            digest,
            createHash('sha256')
              .update(
                await readFile(
                  new URL('../' + name.slice('tools/benchmark/'.length), import.meta.url),
                ),
              )
              .digest('hex'),
          );
        for (const profile of report.profiles) {
          assert.equal(
            profile.providerReads,
            cryptoExpectedProviderReads(profile.mode, operation, 15),
          );
          assert.equal(profile.diagnosticCapture.sensitiveValueFindings, 0);
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(profile.telemetry[key], 0);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.scenarioId, 'crypto.' + operation);
          assert.equal(record.preflightOperations, 5);
          assert.equal(record.sampleCount, 10);
          assert.equal(record.helperCalls, 10);
          assert.equal(record.warmupHelperCalls, 5);
          assert.equal(record.individualOperationTailLatencyObserved, false);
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
            if (phase === 'steady') assert.deepEqual(saved.load, record.loadProfile);
          }
        }
        t.diagnostic(
          JSON.stringify({
            operation,
            profiles: 4,
            steadyCalls: 40,
            warmupCalls: 20,
            preflightCalls: 20,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
