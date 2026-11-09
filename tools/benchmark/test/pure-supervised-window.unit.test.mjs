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

for (const [worker, expected] of [
  ['supervised-window-refusal-worker.mjs', /supervised comparison workload failed/],
  ['supervised-window-failed-exit-worker.mjs', { code: 'ERR_BENCHMARK_WORKER' }],
])
  test(
    `A refused supervised window retains lifecycle counters for ${worker}`,
    {
      timeout: 15000,
      skip: process.platform !== 'linux',
    },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-supervised-window-refused-')),
        output = join(directory, 'reports');
      try {
        await assert.rejects(
          runPureComparison(
            { ...definition(), worker: new URL('./fixtures/' + worker, import.meta.url) },
            selection(output),
          ),
          expected,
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

test('Checked-window trust selection rejects accessors and non-path values without invoking getters', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-window-trust-policy-'));
  let calls = 0;
  try {
    const accessor = definition();
    Object.defineProperty(accessor, 'trustAnchorFile', {
      get() {
        calls++;
        return '/unused/ca.pem';
      },
    });
    const invalid = [
      accessor,
      ...[null, false, {}, new String('/unused/ca.pem')].map((trustAnchorFile) => ({
        ...definition(),
        trustAnchorFile,
      })),
    ];
    for (const [index, candidate] of invalid.entries()) {
      const output = join(directory, 'invalid-' + index);
      await assert.rejects(runPureComparison(candidate, selection(output)));
      await assert.rejects(access(output), { code: 'ENOENT' });
    }
    assert.equal(calls, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
