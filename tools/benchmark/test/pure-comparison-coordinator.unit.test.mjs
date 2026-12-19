// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { runPureComparison } from '../pure-comparison.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

const definition = (options = {}) => ({
  scenarioId: 'owned-coordinator-resource-control',
  fixture: { value: 'owned-coordinator-private-value', leak: false },
  privacyValues: ['owned-coordinator-private-value'],
  privacyField: 'privateFindings',
  worker: new URL('./fixtures/late-collector-privacy-worker.mjs', import.meta.url),
  inputs: { synthetic: true },
  observationCoverage: 'Synthetic process resource and collector controls only',
  ...options,
});

for (const enabled of [false, true])
  test(`Coordinator resource opt-in ${enabled} preserves worker observations and privacy`, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-coordinator-')),
      output = join(directory, 'reports');
    try {
      const report = await runPureComparison(definition({ observeCoordinatorResources: enabled }), [
        '--verify',
        output,
      ]);
      assert.equal(report.records.length, 4);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.collector.receivedBodies, 4);
      assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), enabled);
      for (const row of report.records) {
        assert.equal(row.resource, null);
        assert.equal(Object.hasOwn(row, 'coordinatorResource'), enabled);
        if (enabled) checkCoordinatorResource(row.coordinatorResource);
      }
      const name = 'tools/benchmark/coordinator-resources.mjs';
      assert.equal(Object.hasOwn(report.sourceFilesSha256, name), enabled);
      if (enabled)
        assert.equal(
          report.sourceFilesSha256[name],
          createHash('sha256')
            .update(await readFile(new URL('../coordinator-resources.mjs', import.meta.url)))
            .digest('hex'),
        );
      assert.equal(
        (await readFile(join(output, 'report.json'), 'utf8')).includes(
          'owned-coordinator-private-value',
        ),
        false,
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

test('Coordinator accessors and invalid opt-in values fail before output allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-coordinator-shape-'));
  let getters = 0;
  try {
    for (const [index, value] of ['accessor', 'true', 1, null, {}].entries()) {
      const input = definition(),
        output = join(directory, String(index));
      if (value === 'accessor')
        Object.defineProperty(input, 'observeCoordinatorResources', {
          get() {
            getters++;
            return true;
          },
        });
      else input.observeCoordinatorResources = value;
      await assert.rejects(runPureComparison(input, ['--verify', output]), /captured boolean/);
      await assert.rejects(stat(output), { code: 'ENOENT' });
    }
    assert.equal(getters, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Late collector rejection retains every completed coordinator window without private data', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-coordinator-failed-')),
    output = join(directory, 'reports');
  try {
    await assert.rejects(
      runPureComparison(
        definition({
          observeCoordinatorResources: true,
          fixture: { value: 'owned-coordinator-private-value', leak: true },
        }),
        ['--verify', output],
      ),
      /collector rejected an export/,
    );
    const path = join(output, 'collector-rejection-observations.json'),
      encoded = await readFile(path, 'utf8'),
      checkpoint = JSON.parse(encoded);
    assert.equal(checkpoint.validation, 'UNVERIFIED');
    assert.equal(checkpoint.releaseGate, false);
    assert.equal(checkpoint.collector.rejectedExports, 4);
    assert.equal(checkpoint.coordinatorProfiles.length, 4);
    for (const row of checkpoint.coordinatorProfiles) checkCoordinatorResource(row.resource);
    assert.equal(encoded.includes('owned-coordinator-private-value'), false);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('A coordinator-enabled checkpoint never overwrites a foreign file or replaces the primary failure', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-coordinator-exclusive-')),
    output = join(directory, 'reports'),
    path = join(output, 'collector-rejection-observations.json'),
    primary = new Error('Owned coordinator completion refusal');
  try {
    await assert.rejects(
      runPureComparison(
        definition({
          observeCoordinatorResources: true,
          async verifyCompletion() {
            await writeFile(path, 'Foreign resource checkpoint', { flag: 'wx' });
            throw primary;
          },
        }),
        ['--verify', output],
      ),
      (error) => {
        assert.ok(error instanceof AggregateError);
        assert.equal(error.errors[0], primary);
        assert.equal(error.errors[1].code, 'EEXIST');
        return true;
      },
    );
    assert.equal(await readFile(path, 'utf8'), 'Foreign resource checkpoint');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('A failed physical worker retains its coordinator window and prevents a passing report', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-coordinator-worker-')),
    output = join(directory, 'reports');
  try {
    await assert.rejects(
      runPureComparison(
        definition({
          observeCoordinatorResources: true,
          worker: new URL('./fixtures/coordinator-failed-worker.mjs', import.meta.url),
        }),
        ['--verify', output],
      ),
      /isolated pure-helper workload failed/,
    );
    const checkpoint = JSON.parse(
      await readFile(join(output, 'collector-rejection-observations.json'), 'utf8'),
    );
    assert.equal(checkpoint.validation, 'UNVERIFIED');
    assert.equal(checkpoint.releaseGate, false);
    assert.equal(checkpoint.coordinatorProfiles.length, 1);
    assert.ok(
      ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(
        checkpoint.coordinatorProfiles[0].mode,
      ),
    );
    checkCoordinatorResource(checkpoint.coordinatorProfiles[0].resource);
    await assert.rejects(stat(join(output, 'report.json')), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
