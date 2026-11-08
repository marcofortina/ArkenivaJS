// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { capabilityPlan, capabilityMetadata } from '../routing-capabilities-sustained-policy.mjs';
import { capabilityUsage } from '../routing-capabilities-sustained-evidence.mjs';
import { createCapabilityLogSink } from '../routing-capabilities-workload.mjs';

test('Visible-count plans are explicit and keep fixed common load and normative windows', () => {
  const output = join(tmpdir(), 'owned-capability-plan');
  for (const visible of [0, 10, 100, 1000]) {
    const plan = capabilityPlan(['--smoke', '--output', output, '--visible', String(visible)]);
    assert.equal(plan.visible, visible);
    assert.equal(plan.rate, 2);
    assert.equal(plan.concurrency, 1);
    assert.deepEqual([plan.warmupSeconds, plan.measuredSeconds], [1, 2]);
  }
  assert.throws(() => capabilityPlan(['--measure', '--output', output, '--visible', '10']));
  const full = capabilityPlan([
    '--measure',
    '--output',
    output,
    '--visible',
    '1000',
    '--rate',
    '2',
    '--concurrency',
    '1',
  ]);
  assert.deepEqual([full.warmupSeconds, full.measuredSeconds], [60, 180]);
  for (const visible of ['1001', '-1', '1', '10.0', '010'])
    assert.throws(() => capabilityPlan(['--verify', '--output', output, '--visible', visible]));
  assert.throws(() =>
    capabilityPlan(['--verify', '--output', output, '--visible', '10', '--visible', '100']),
  );
});

test('Verify and short smoke never become measured release acceptance', () => {
  for (const planKind of ['verify', 'smoke']) {
    const value = capabilityMetadata(
      { planKind },
      { measured: true, releaseGate: true, timed: planKind === 'smoke' },
    );
    assert.equal(value.measured, false);
    assert.equal(value.releaseGate, false);
    assert.equal(value.classification, 'FUNCTIONAL_PROBE');
    assert.equal(value.timed, planKind === 'smoke');
  }
  assert.equal(
    capabilityMetadata({ planKind: 'measure' }).classification,
    'DECLARED_CONTROLLED_CAMPAIGN',
  );
});

const fixture = {
  issuer: 'owned-issuer',
  audience: 'owned-audience',
  token: 'owned-token',
  invalidToken: 'owned-invalid',
  otherToken: 'owned-other',
  emptyToken: 'owned-empty',
  foreignToken: 'owned-foreign',
  unscopedToken: 'owned-unscoped',
  expandedToken: 'owned-expanded',
  otherExpandedToken: 'owned-other-expanded',
  row: 'owned-row',
  otherRow: 'owned-other-row',
  implementationHint: 'owned-hint',
  privateKeyFile: 'owned-key-path',
  certificateFile: 'owned-cert-path',
  ca: 'owned-ca',
};
test('Empty discovery usage cannot masquerade as one authenticated HTTP parent', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-capability-missing-parent-'));
  try {
    await writeFile(join(directory, 'usage.jsonl'), '', { mode: 0o600 });
    await assert.rejects(
      capabilityUsage(
        directory,
        fixture,
        { exported: 0, enqueued: 0 },
        { requests: 1, responseBytes: 0 },
      ),
      /exactly one HTTP usage parent/,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Usage rotations reject missing generations and symlinks without changing default retention', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-capability-rotation-'));
  try {
    await writeFile(join(directory, 'usage.jsonl'), '', { mode: 0o600 });
    await writeFile(join(directory, 'usage.jsonl.2'), '', { mode: 0o600 });
    await assert.rejects(
      capabilityUsage(
        directory,
        fixture,
        { exported: 0, enqueued: 0 },
        { requests: 0, responseBytes: 0 },
      ),
    );
    await rm(join(directory, 'usage.jsonl.2'));
    await symlink(join(directory, 'usage.jsonl'), join(directory, 'usage.jsonl.1'));
    await assert.rejects(
      capabilityUsage(
        directory,
        fixture,
        { exported: 0, enqueued: 0 },
        { requests: 0, responseBytes: 0 },
      ),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Discovery log privacy detects a multibyte private path across native chunks and invalid EOF', () => {
  const path = join(tmpdir(), 'owned-é-private-path'),
    bytes = Buffer.from(path),
    boundary = bytes.indexOf(Buffer.from('é')) + 1,
    logs = createCapabilityLogSink([path]);
  try {
    logs.destination.write(bytes.subarray(0, boundary));
    logs.destination.write(bytes.subarray(boundary));
    assert.throws(() => logs.finish());
  } finally {
    logs.destination.destroy();
  }
  const invalid = createCapabilityLogSink([path]);
  try {
    invalid.destination.write(Buffer.from([0xc3]));
    assert.throws(() => invalid.finish());
  } finally {
    invalid.destination.destroy();
  }
  const clean = createCapabilityLogSink([path]);
  try {
    clean.destination.write(Buffer.from('safe technical log'));
    clean.finish();
  } finally {
    clean.destination.destroy();
  }
});
