// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { fork } from 'node:child_process';

async function worker(mode, endpoint, ratio) {
  const child = fork(new URL('./fixtures/sampling-ratio-worker.mjs', import.meta.url), [], {
    execArgv: [],
    serialization: 'advanced',
    stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    env: {
      NODE_ENV: 'test',
      LANG: 'C.UTF-8',
      ...(ratio === undefined ? {} : { ARKENIVA_SAMPLING_RATIO_TEST: JSON.stringify(ratio) }),
    },
  });
  let message;
  const closed = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.on('message', (value) => {
      assert.equal(message, undefined);
      message = value;
    });
    child.once('close', (code, signal) => resolve({ code, signal, message }));
  });
  const timer = setTimeout(() => child.kill('SIGKILL'), 8000);
  try {
    child.send({ mode, fixture: {}, measure: false, endpoint });
    return await closed;
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await closed;
    }
  }
}

test(
  'Real worker startup preserves legacy sampling and permits explicit STANDARD0.1 while DETAILED stays1',
  { timeout: 20000 },
  async () => {
    const server = createServer((request, response) => {
      let bytes = 0;
      request.on('data', (chunk) => {
        bytes += chunk.length;
        if (bytes > 1048576) request.destroy();
      });
      request.once('end', () => response.writeHead(200).end('{}'));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const endpoint = 'http://127.0.0.1:' + server.address().port;
      for (const ratio of [undefined, 0.1])
        for (const mode of ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']) {
          const result = await worker(mode, endpoint, ratio);
          assert.equal(result.code, 0);
          assert.equal(result.signal, null);
          assert.equal(result.message.ok, true);
          assert.equal(
            result.message.result.verification.configuredRatio,
            mode === 'STANDARD' ? (ratio ?? 1) : mode === 'DETAILED' ? 1 : null,
          );
          assert.equal(result.message.result.resource, null);
          assert.deepEqual(result.message.result.records, []);
        }
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  },
);

test('Unsupported sampling values fail before native workload or SDK startup', async () => {
  for (const ratio of [null, 0, -1, 0.5, 2, '0.1']) {
    const result = await worker('BASELINE', undefined, ratio);
    assert.equal(result.code, 1);
    assert.equal(result.signal, null);
    assert.deepEqual(result.message, { ok: false });
  }
});
