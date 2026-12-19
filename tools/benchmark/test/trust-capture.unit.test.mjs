// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile, symlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { createHttpTlsFixture } from '../http-tls.mjs';
import { runSupervisedWorker } from '../supervised-resources.mjs';

test('Supervised trust capture accepts an owned CA and refuses aliases and empty files', async () => {
  const fixture = await createHttpTlsFixture(),
    original = await readFile(fixture.certificateFile),
    directory = dirname(fixture.certificateFile),
    alias = join(directory, 'ca-alias.pem'),
    empty = join(directory, 'ca-empty.pem'),
    worker = new URL('./fixtures/supervised-worker.mjs', import.meta.url);
  try {
    await symlink(fixture.certificateFile, alias);
    await writeFile(empty, '', { mode: 0o600 });
    for (const trustAnchorFile of [alias, empty])
      await assert.rejects(runSupervisedWorker(worker, {}, { trustAnchorFile }), {
        code: 'ERR_BENCHMARK_POLICY',
      });
    const result = await runSupervisedWorker(
      worker,
      { mode: 'normal', bytes: Buffer.from([1, 2, 3]), number: 42n },
      { trustAnchorFile: fixture.certificateFile, timeoutMs: 5000 },
    );
    assert.equal(result.message.number, 42n);
    assert.equal(result.resource.allChildrenWaited, true);
    assert.equal(result.resource.remainingOwnedProcesses, 0);
    assert.deepEqual(await readFile(fixture.certificateFile), original);
  } finally {
    await fixture.close();
  }
});
