// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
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
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );
