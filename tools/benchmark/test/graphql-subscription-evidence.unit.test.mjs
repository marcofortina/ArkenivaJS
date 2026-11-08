// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, readFile, rm, symlink, link, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import {
  subscriptionArtifactMetadata,
  captureSubscriptionUsage,
  captureSubscriptionArtifact,
  createSubscriptionRawCapture,
  saveSubscriptionCheckpoint,
} from '../graphql-subscription-evidence.mjs';
import { subscriptionRunMetadata } from '../graphql-subscription.mjs';

test('Owned usage capture rejects rotation gaps, links, incomplete/oversized records and malformed UTF8', async () => {
  for (const kind of ['gap', 'symlink', 'hardlink', 'incomplete', 'oversized', 'utf8']) {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-invalid-usage-'));
    try {
      const active = join(directory, 'usage.jsonl');
      await writeFile(
        active,
        kind === 'incomplete'
          ? '{}'
          : kind === 'oversized'
            ? 'x'.repeat(65537)
            : kind === 'utf8'
              ? Buffer.from([255, 10])
              : '',
        { mode: 0o600 },
      );
      if (kind === 'gap') await writeFile(join(directory, 'usage.jsonl.2'), '', { mode: 0o600 });
      if (kind === 'symlink') await symlink(active, join(directory, 'usage.jsonl.1'));
      if (kind === 'hardlink') await link(active, join(directory, 'another-owned-name'));
      await assert.rejects(captureSubscriptionUsage(directory));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('Completed numeric receipt batches survive an exclusive checkpoint write failure without overwrite', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-raw-retention-'));
  let capture;
  try {
    capture = await createSubscriptionRawCapture(directory, 'FRAMEWORK');
    await capture.append([{ connection: 0, event: 0, latencyMs: 1.25 }]);
    const expected = capture.snapshot();
    await capture.close();
    const metadata = {
      ...(await subscriptionRunMetadata(
        'verify',
        fileURLToPath(new URL('../../../', import.meta.url)),
      )),
      mode: 'FRAMEWORK',
    };
    await saveSubscriptionCheckpoint(directory, 'owned-checkpoint.json', metadata, {
      status: 'UNVERIFIED',
      sampleCount: 1,
      raw: expected,
    });
    await assert.rejects(
      saveSubscriptionCheckpoint(directory, 'owned-checkpoint.json', metadata, {
        status: 'UNVERIFIED',
        sampleCount: 0,
      }),
      { code: 'EEXIST' },
    );
    const bytes = await readFile(join(directory, expected.file));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), expected.sha256);
    const saved = JSON.parse(await readFile(join(directory, 'owned-checkpoint.json'), 'utf8'));
    assert.equal(saved.sampleCount, 1);
    assert.deepEqual(saved.raw, expected);
    assert.equal(saved.measured, false);
    assert.equal((await stat(join(directory, 'owned-checkpoint.json'))).mode & 0o777, 0o600);
  } finally {
    await capture?.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test('An owned empty SDK artifact has its exact zero-length hash with no source-file policy relaxation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-empty-sdk-'));
  try {
    await writeFile(join(directory, 'otlp.jsonl'), '', { mode: 0o600 });
    assert.deepEqual(await captureSubscriptionArtifact(directory, 'otlp.jsonl', 1024), {
      file: 'otlp.jsonl',
      bytes: 0,
      sha256: createHash('sha256').digest('hex'),
    });
    await assert.rejects(captureSubscriptionArtifact(directory, '../foreign', 1024));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Declared GraphQL run kinds alone qualify measurements while actual observations qualify timing', () => {
  for (const kind of ['verify', 'smoke', 'sustained']) {
    const value = subscriptionArtifactMetadata(
      { kind },
      {
        measured: true,
        releaseGate: true,
        sampleCount: 300,
        resource: { elapsedMs: 1, cpuDeltaMicros: { user: 1, system: 2 } },
      },
    );
    assert.equal(value.measured, kind === 'sustained');
    assert.equal(
      value.classification,
      kind === 'sustained' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    );
    assert.equal(value.timed, true);
    assert.equal(value.releaseGate, false);
    assert.equal(value.sampleCount, 300);
    assert.deepEqual(value.cpuDelta, { user: 1, system: 2 });
  }
  assert.equal(subscriptionArtifactMetadata({ kind: 'verify' }).timed, false);
});
