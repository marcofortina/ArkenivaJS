// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, readdir, rm, stat, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runPureComparison } from '../pure-comparison.mjs';

const definition = () => ({
  scenarioId: 'owned-supervised-window-refusal',
  fixture: {},
  privacyValues: [],
  privacyField: 'privateFindings',
  worker: new URL('./fixtures/supervised-window-refusal-worker.mjs', import.meta.url),
  sustainedOperations: ['probe'],
  superviseProcessTree: true,
  resourceProfile: 'sustained',
  profileTimeoutMs: 30000,
});
const selection = (output, measured = false) => [
  measured ? '--sustained-measure' : '--sustained-smoke',
  '--operation',
  'probe',
  '--rate',
  '5',
  '--batch',
  '1',
  '--output',
  output,
];

test('Supervised windows require an explicit resource profile and full duration budget', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-supervised-window-policy-'));
  try {
    for (const [name, changed, measured, message] of [
      [
        'standard',
        { resourceProfile: 'standard' },
        false,
        /explicit sustained supervision profile/,
      ],
      ['short-budget', { profileTimeoutMs: 30000 }, true, /full supervised duration budget/],
    ]) {
      const output = join(directory, name);
      await assert.rejects(
        runPureComparison({ ...definition(), ...changed }, selection(output, measured)),
        message,
      );
      await assert.rejects(stat(output), { code: 'ENOENT' });
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'A refused supervised window retains actual lifecycle counters before rejection',
  {
    timeout: 15000,
    skip: process.platform !== 'linux',
  },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-supervised-window-refused-')),
      output = join(directory, 'reports');
    try {
      await assert.rejects(
        runPureComparison(definition(), selection(output)),
        /supervised comparison workload failed/,
      );
      await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
      const profiles = (await readdir(output)).filter((name) =>
        ['baseline', 'framework', 'standard', 'detailed'].includes(name),
      );
      assert.equal(profiles.length, 1);
      const saved = JSON.parse(
        await readFile(join(output, profiles[0], 'lifecycle-observations.json'), 'utf8'),
      );
      assert.equal(saved.validation, 'UNVERIFIED');
      assert.equal(saved.releaseGate, false);
      assert.equal(saved.workerReportedOk, false);
      assert.equal(saved.resource.allChildrenWaited, true);
      assert.equal(saved.resource.remainingOwnedProcesses, 0);
      for (const pid of saved.resource.observedPids) await assert.rejects(access('/proc/' + pid));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
