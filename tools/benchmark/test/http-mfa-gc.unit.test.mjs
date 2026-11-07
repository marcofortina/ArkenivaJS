// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

for (const collector of ['http', 'mfa'])
  test(
    'Actual ' + collector + ' collector drains only original-window GC events',
    { timeout: 15000 },
    async () => {
      const result = await promisify(execFile)(
        process.execPath,
        [
          '--expose-gc',
          '--max-old-space-size=256',
          fileURLToPath(new URL('./fixtures/http-mfa-gc-worker.mjs', import.meta.url)),
          collector,
        ],
        { timeout: 10000, maxBuffer: 65536, env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test' } },
      );
      assert.equal(result.stderr, '');
      const proof = JSON.parse(result.stdout);
      assert.equal(proof.collector, collector);
      assert.ok(proof.independentInWindow >= 2);
      assert.ok(proof.independentOutside >= 1);
      assert.equal(proof.originalWindowOnly, true);
      assert.equal(proof.repeatedCloseRejected, true);
      if (collector === 'mfa') {
        assert.equal(proof.outsideCpuExcluded, true);
        assert.equal(proof.outsideMemoryExcluded, true);
      } else assert.equal(proof.originalPausePercentilesPreserved, true);
    },
  );
