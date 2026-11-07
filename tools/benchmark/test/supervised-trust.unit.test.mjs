// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test, mock, after } from 'node:test';
import fs from 'node:fs/promises';
import { createServer } from 'node:https';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { serialize } from 'node:v8';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createHttpTlsFixture } from '../http-tls.mjs';
import { runSupervisedWorker } from '../supervised-resources.mjs';

const worker = new URL('./fixtures/supervised-trust-worker.mjs', import.meta.url);
const ownedTemporaryRoot = await fs.mkdtemp(join(tmpdir(), 'arkenivajs-trust-tests-')),
  previousTemporaryRoot = process.env.TMPDIR;
process.env.TMPDIR = ownedTemporaryRoot;
after(async () => {
  if (previousTemporaryRoot === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = previousTemporaryRoot;
  await fs.rm(ownedTemporaryRoot, { recursive: true, force: true });
});
const captures = async () =>
  (await fs.readdir(tmpdir()))
    .filter((name) => name.startsWith('arkenivajs-benchmark-trust-'))
    .sort();

test('Sustained supervisor admission preserves ordinary deadlines and the finite sampling budget', async () => {
  for (const options of [
    { timeoutMs: 120001 },
    { profile: 'unbounded' },
    { profile: 'sustained', timeoutMs: 300001 },
    { profile: 'sustained', timeoutMs: 300000, sampleIntervalMs: 5 },
  ])
    await assert.rejects(runSupervisedWorker(worker, {}, options), {
      code: 'ERR_BENCHMARK_POLICY',
    });
  const observed = await runSupervisedWorker(
    worker,
    { url: 'https://localhost:1' },
    {
      profile: 'sustained',
      timeoutMs: 300000,
      sampleIntervalMs: 50,
    },
  );
  assert.equal(observed.message.rejected, true);
  assert.equal(observed.resource.allChildrenWaited, true);
  assert.equal(observed.resource.remainingOwnedProcesses, 0);
});

test(
  'Captured private CA enables real child HTTPS without inheriting environment and retires on timeout',
  { timeout: 15000 },
  async () => {
    const tls = await createHttpTlsFixture(),
      before = await captures();
    const server = createServer(
      { key: await fs.readFile(tls.privateKeyFile), cert: await fs.readFile(tls.certificateFile) },
      (_req, response) => response.end('ok'),
    );
    await new Promise((done) => server.listen(0, '127.0.0.1', done));
    const url = 'https://localhost:' + server.address().port;
    const previous = process.env.ARKENIVA_PRIVATE_SUPERVISOR_TEST,
      previousNodeOptions = process.env.NODE_OPTIONS;
    process.env.NODE_OPTIONS = '--trace-warnings';
    process.env.ARKENIVA_PRIVATE_SUPERVISOR_TEST = 'must-not-reach-worker';
    try {
      const rejected = await runSupervisedWorker(worker, { url }, { timeoutMs: 5000 });
      assert.equal(rejected.message.rejected, true);
      const trusted = await runSupervisedWorker(
        worker,
        { url },
        { timeoutMs: 5000, trustAnchorFile: tls.certificateFile },
      );
      assert.deepEqual(trusted.message, {
        authorized: true,
        status: 200,
        immutableCapture: true,
        trustProvided: true,
        inheritedPrivateEnvironment: false,
        nodeOptionsInherited: false,
      });
      assert.equal(trusted.resource.remainingOwnedProcesses, 0);
      assert.deepEqual(await captures(), before);
      const error = await runSupervisedWorker(
        worker,
        { hang: true },
        { timeoutMs: 300, trustAnchorFile: tls.certificateFile },
      ).catch((failure) => failure);
      assert.equal(error.code, 'ERR_BENCHMARK_TIMEOUT');
      assert.equal(error.resource.remainingOwnedProcesses, 0);
      for (const pid of error.resource.observedPids)
        await assert.rejects(fs.access('/proc/' + pid));
      assert.deepEqual(await captures(), before);
    } finally {
      if (previousNodeOptions === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = previousNodeOptions;
      if (previous === undefined) delete process.env.ARKENIVA_PRIVATE_SUPERVISOR_TEST;
      else process.env.ARKENIVA_PRIVATE_SUPERVISOR_TEST = previous;
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
      await tls.close();
    }
  },
);

test('Private trust capture refuses symlinks, oversized input and real regular-file replacement', async () => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'arkenivajs-ca-admission-')),
    tls = await createHttpTlsFixture(),
    before = await captures();
  try {
    const link = join(directory, 'link.pem'),
      large = join(directory, 'large.pem'),
      file = join(directory, 'ca.pem');
    await fs.symlink(tls.certificateFile, link);
    await fs.writeFile(large, Buffer.alloc(65537));
    for (const path of [link, large, tls.privateKeyFile, 'relative.pem', directory])
      await assert.rejects(runSupervisedWorker(worker, {}, { trustAnchorFile: path }), {
        code: 'ERR_BENCHMARK_POLICY',
      });
    await fs.copyFile(tls.certificateFile, file);
    const actual = fs.lstat;
    const replacement = mock.method(fs, 'lstat', async (path, ...options) => {
      const held = await actual(path, ...options);
      if (path === file) {
        await fs.rename(file, file + '.original');
        await fs.copyFile(tls.certificateFile, file);
      }
      return held;
    });
    try {
      await assert.rejects(runSupervisedWorker(worker, {}, { trustAnchorFile: file }), {
        code: 'ERR_BENCHMARK_POLICY',
      });
    } finally {
      replacement.mock.restore();
    }
    assert.deepEqual(await captures(), before);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
    await tls.close();
  }
});

test('Direct bridge refuses arbitrary or foreign-process trust paths before worker creation', async () => {
  for (const trust of ['/tmp/arbitrary-trust.pem', '/proc/1/fd/3']) {
    const child = spawn(
      process.execPath,
      [fileURLToPath(new URL('../supervised-bridge.mjs', import.meta.url))],
      {
        env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test', NODE_EXTRA_CA_CERTS: trust },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    const closed = once(child, 'close');
    child.stdin.end(
      JSON.stringify({
        inputBase64: serialize({ url: 'https://localhost:1' }).toString('base64'),
        maxMessageBytes: 1048576,
        worker: fileURLToPath(worker),
      }),
    );
    const [code] = await closed;
    assert.equal(code, 1);
  }
});

test('Trust capture bounds FD reads when an actual regular CA file grows after stat', async () => {
  const directory = await fs.mkdtemp(join(tmpdir(), 'arkenivajs-ca-growth-')),
    tls = await createHttpTlsFixture(),
    before = await captures();
  try {
    const file = join(directory, 'ca.pem');
    await fs.copyFile(tls.certificateFile, file);
    const actualOpen = fs.open;
    let requestedBytes = 0,
      readBytes = 0;
    const opening = mock.method(fs, 'open', async (path, ...args) => {
      const handle = await actualOpen(path, ...args);
      if (path !== file) return handle;
      const actualStat = handle.stat.bind(handle),
        actualRead = handle.read.bind(handle);
      let calls = 0;
      mock.method(handle, 'stat', async (...options) => {
        const held = await actualStat(...options);
        if (++calls === 1) await fs.appendFile(file, Buffer.alloc(262144, 65));
        return held;
      });
      mock.method(handle, 'read', async (...options) => {
        requestedBytes += options[2];
        const result = await actualRead(...options);
        readBytes += result.bytesRead;
        return result;
      });
      return handle;
    });
    try {
      await assert.rejects(runSupervisedWorker(worker, {}, { trustAnchorFile: file }), {
        code: 'ERR_BENCHMARK_POLICY',
      });
    } finally {
      opening.mock.restore();
    }
    assert.equal(requestedBytes, 65537);
    assert.equal(readBytes, 65537);
    assert.deepEqual(await captures(), before);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
    await tls.close();
  }
});
