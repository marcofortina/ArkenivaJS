// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runPureComparison } from '../pure-comparison.mjs';

for (const leak of [false, true])
  test(
    `The coordinator independently ${leak ? 'rejects private' : 'accepts clean'} final exports after early worker statistics`,
    { timeout: 15000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-final-export-'));
      try {
        const output = join(directory, 'reports'),
          marker = 'owned-forbidden-fixture-value';
        const definition = {
          scenarioId: 'synthetic-final-export-guard',
          fixture: { value: marker, leak },
          privacyValues: [marker],
          privacyField: 'privateFindings',
          worker: new URL('./fixtures/late-collector-privacy-worker.mjs', import.meta.url),
          inputs: { synthetic: true },
          observationCoverage: 'Synthetic collector guard only; no real SDK or provider claim',
        };
        if (leak) {
          await assert.rejects(
            runPureComparison(definition, ['--verify', output]),
            /collector rejected an export/,
          );
          await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
          const checkpoint = join(output, 'collector-rejection-observations.json'),
            encoded = await readFile(checkpoint, 'utf8'),
            observed = JSON.parse(encoded);
          assert.equal(observed.validation, 'UNVERIFIED');
          assert.equal(observed.releaseGate, false);
          assert.equal(observed.collector.receivedBodies, 0);
          assert.equal(observed.collector.rejectedExports, 4);
          assert.equal(observed.collector.rejectionStages.privacy, 4);
          assert.equal(encoded.includes(marker), false);
          assert.equal((await stat(checkpoint)).mode & 0o777, 0o600);
        } else {
          const report = await runPureComparison(definition, ['--verify', output]);
          assert.equal(report.collector.receivedBodies, 4);
          assert.equal(report.records.length, 4);
          assert.equal(report.measured, false);
          assert.equal(report.releaseGate, false);
          assert.equal(
            (await readFile(join(output, 'report.json'), 'utf8')).includes(marker),
            false,
          );
          await assert.rejects(stat(join(output, 'collector-rejection-observations.json')), {
            code: 'ENOENT',
          });
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

test('Collector checkpoint failure preserves the primary error and a foreign file', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-collector-checkpoint-')),
    output = join(directory, 'reports'),
    checkpoint = join(output, 'collector-rejection-observations.json'),
    primary = new Error('The owned completion control failed');
  try {
    await assert.rejects(
      runPureComparison(
        {
          scenarioId: 'synthetic-checkpoint-ownership-guard',
          fixture: { value: 'owned-private-completion-value', leak: false },
          privacyValues: ['owned-private-completion-value'],
          privacyField: 'privateFindings',
          worker: new URL('./fixtures/late-collector-privacy-worker.mjs', import.meta.url),
          inputs: { synthetic: true },
          observationCoverage: 'Synthetic checkpoint ownership and failure preservation only',
          async verifyCompletion() {
            await writeFile(checkpoint, 'Foreign checkpoint', { flag: 'wx' });
            throw primary;
          },
        },
        ['--verify', output],
      ),
      (error) => {
        assert.ok(error instanceof AggregateError);
        assert.equal(error.errors[0], primary);
        assert.equal(error.errors[1].code, 'EEXIST');
        assert.equal(error.cause, error.errors[1]);
        return true;
      },
    );
    assert.equal(await readFile(checkpoint, 'utf8'), 'Foreign checkpoint');
    await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
