// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runPureComparison } from '../pure-comparison.mjs';

const definition = () => ({
  scenarioId: 'owned-completion-control',
  fixture: { leak: false },
  privacyValues: ['owned-completion-private-marker'],
  privacyField: 'privateFindings',
  worker: new URL('./fixtures/late-collector-privacy-worker.mjs', import.meta.url),
  inputs: { synthetic: true },
  observationCoverage: 'Synthetic completion guard, no real provider claim',
});

for (const outcome of ['accept', 'throw', 'false'])
  test(`Completion checks ${outcome} before a final report exists`, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-completion-')),
      output = join(directory, 'reports');
    let calls = 0;
    try {
      const input = definition();
      input.verifyCompletion = async (profiles) => {
        calls++;
        assert.equal(profiles.length, 4);
        assert.deepEqual(profiles.map((p) => p.mode).sort(), [
          'BASELINE',
          'DETAILED',
          'FRAMEWORK',
          'STANDARD',
        ]);
        await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
        if (outcome === 'throw') throw new Error('Owned upstream counter mismatch');
        if (outcome === 'false') return false;
      };
      if (outcome === 'accept') {
        const report = await runPureComparison(input, ['--verify', output]);
        assert.equal(report.records.length, 4);
        assert.equal(report.releaseGate, false);
      } else {
        await assert.rejects(
          runPureComparison(input, ['--verify', output]),
          /upstream counter|completion check rejected/,
        );
        await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
      }
      assert.equal(calls, 1);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

test('Completion accessors and non-functions fail before output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-completion-shape-'));
  let getters = 0;
  try {
    for (const kind of ['accessor', 'value']) {
      const input = definition(),
        output = join(directory, kind);
      if (kind === 'accessor')
        Object.defineProperty(input, 'verifyCompletion', {
          get() {
            getters++;
            return () => undefined;
          },
        });
      else input.verifyCompletion = false;
      await assert.rejects(runPureComparison(input, ['--verify', output]), /captured function/);
      await assert.rejects(stat(output), { code: 'ENOENT' });
    }
    assert.equal(getters, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
