// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile, fork } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const execute = promisify(execFile),
  cli = fileURLToPath(new URL('../crypto.mjs', import.meta.url));

test(
  'Native CPU and HTTP tracing preserve the advanced IPC comparison corpus through physical exit',
  { timeout: 15000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-crypto-profile-ipc-'));
    let child;
    try {
      const path = join(directory, 'child.mjs');
      await writeFile(
        path,
        `// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>
import { setTimeout as delay } from 'node:timers/promises';
process.send({ type: 'result', fingerprints: ['f'.repeat(64)], report: { marker: 'owned-public-sentinel' } });
await delay(20);
process.disconnect();
`,
        { mode: 0o600 },
      );
      let message,
        noise = 0;
      await new Promise((resolve, reject) => {
        child = fork(path, [], {
          serialization: 'advanced',
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
          env: {},
          execArgv: [
            '--cpu-prof',
            '--cpu-prof-interval=1000',
            '--cpu-prof-dir=' + directory,
            '--cpu-prof-name=sentinel.cpuprofile',
            '--trace-event-categories=v8,node.http',
            '--trace-event-file-pattern=' + join(directory, 'trace.json'),
          ],
          timeout: 10000,
        });
        for (const stream of [child.stdout, child.stderr])
          stream.on('data', (bytes) => {
            noise += bytes.length;
          });
        child.on('message', (value) => {
          assert.equal(message, undefined);
          message = value;
        });
        child.once('error', reject);
        child.once('exit', (code) =>
          code === 0 ? resolve() : reject(new Error('Owned IPC diagnostic child failed')),
        );
      });
      assert.equal(noise, 0);
      assert.deepEqual(message, {
        type: 'result',
        fingerprints: ['f'.repeat(64)],
        report: { marker: 'owned-public-sentinel' },
      });
      assert.ok(
        JSON.parse(await readFile(join(directory, 'sentinel.cpuprofile'), 'utf8')).nodes.length > 0,
      );
      assert.ok(
        JSON.parse(await readFile(join(directory, 'trace.json'), 'utf8')).traceEvents.length > 0,
      );
    } finally {
      if (child && child.exitCode === null) {
        const exited = new Promise((resolve) => child.once('exit', resolve));
        child.kill('SIGKILL');
        await exited;
      }
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test('Native CPU diagnostics require explicit disposal and reject unsafe output before fixture allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-crypto-diagnostic-'));
  try {
    for (const [args, allowed] of [
      [['--profile-standard', join(directory, 'unauthorized')], false],
      [['--profile-standard', 'relative'], true],
      [
        [
          '--profile-standard',
          fileURLToPath(new URL('../../forbidden-crypto-diagnostic', import.meta.url)),
        ],
        true,
      ],
      [['--profile-standard', join(directory, 'extra'), '--mode', 'STANDARD'], true],
      [['--full', join(directory, 'full')], true],
    ])
      await assert.rejects(
        execute(process.execPath, [cli, ...args], {
          timeout: 5000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_CRYPTO_DIAGNOSTIC_DISPOSABLE: allowed ? '1' : '' },
        }),
      );
    assert.deepEqual(await readdir(directory), []);
    const existing = join(directory, 'existing');
    await writeFile(existing, 'preserve');
    await assert.rejects(
      execute(process.execPath, [cli, '--profile-standard', existing], {
        timeout: 5000,
        maxBuffer: 65536,
        env: { ...process.env, ARKENIVA_CRYPTO_DIAGNOSTIC_DISPOSABLE: '1' },
      }),
    );
    assert.equal(await readFile(existing, 'utf8'), 'preserve');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
