// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test, mock } from 'node:test';
import fs from 'node:fs';
import { mkdtemp, writeFile, rename, rm, symlink, link, chmod, mkdir } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { captureGraphqlH2Artifact } from '../graphql-h2-evidence.mjs';
import { captureSubscriptionArtifact } from '../graphql-subscription-evidence.mjs';
import { captureSharedArtifacts } from '../graphql-subscription-shared-evidence.mjs';

const readers = [
  ['HTTP2', (directory) => captureGraphqlH2Artifact(directory, 'otlp.jsonl', 32)],
  ['subscription', (directory) => captureSubscriptionArtifact(directory, 'otlp.jsonl', 32)],
  ['shared subscription', (directory) => captureSharedArtifacts(directory, {}, [])],
];

for (const [name, capture] of readers) {
  test(name + ' rejects a file replaced immediately after its descriptor opens', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-held-evidence-')),
      target = join(directory, 'otlp.jsonl'),
      originalOpen = fs.promises.open;
    let substitutions = 0;
    await writeFile(target, '{}\n', { mode: 0o600 });
    const intercepted = mock.method(fs.promises, 'open', async (path, ...arguments_) => {
      const handle = await originalOpen(path, ...arguments_);
      if (path === target && substitutions++ === 0) {
        try {
          await rename(target, join(directory, 'original.jsonl'));
          await writeFile(target, '{}\n', { mode: 0o600, flag: 'wx' });
        } catch (error) {
          await handle.close();
          throw error;
        }
      }
      return handle;
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(capture(directory));
      assert.equal(substitutions, 1);
    } finally {
      intercepted.mock.restore();
      syncBuiltinESMExports();
      await rm(directory, { recursive: true, force: true });
    }
  });

  test(name + ' preserves empty evidence and rejects links and public files', async () => {
    for (const kind of ['empty', 'symlink', 'hardlink', 'public']) {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-held-policy-')),
        target = join(directory, 'otlp.jsonl');
      try {
        await writeFile(target, '', { mode: 0o600 });
        if (kind === 'symlink') {
          await rename(target, join(directory, 'original.jsonl'));
          await symlink(join(directory, 'original.jsonl'), target);
        }
        if (kind === 'hardlink') await link(target, join(directory, 'alias.jsonl'));
        if (kind === 'public') await chmod(target, 0o644);
        if (kind === 'empty') {
          const result = await capture(directory),
            artifact = result.members?.[0] ?? result;
          assert.equal(artifact.bytes, 0);
          assert.equal(artifact.sha256, createHash('sha256').digest('hex'));
        } else await assert.rejects(capture(directory));
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  });
}

test('Recursive shared capture accepts its own sidecars while retaining directory identity', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-held-nested-'));
  try {
    await mkdir(join(directory, 'BASELINE'), { mode: 0o700 });
    await writeFile(join(directory, 'BASELINE', 'otlp.jsonl'), '', { mode: 0o600 });
    const result = await captureSharedArtifacts(directory, {}, []);
    assert.equal(result.members.length, 1);
    assert.equal(result.members[0].file, 'BASELINE/otlp.jsonl');
    assert.equal(result.totalBytes, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
