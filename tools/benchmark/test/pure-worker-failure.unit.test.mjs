// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, stat, rm, symlink, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { createPureWorkerFailureCheckpoint } from '../pure-worker-failure.mjs';
import { runSupervisedWorker } from '../supervised-resources.mjs';

const worker = new URL('./fixtures/pure-worker-failure-worker.mjs', import.meta.url),
  marker = 'owned-private-stage-marker';

test(
  'Private failure checkpoints reject path aliases and unknown fields and preserve the first failure',
  { skip: process.platform !== 'linux' },
  async () => {
    const root = await mkdtemp(join(tmpdir(), 'ak-worker-failure-policy-')),
      directory = join(root, 'owned'),
      alias = join(root, 'alias');
    await mkdir(directory, { mode: 0o700 });
    await symlink(directory, alias);
    const checkpoint = createPureWorkerFailureCheckpoint();
    try {
      assert.throws(() => checkpoint.selectDirectory(alias));
      assert.throws(() => checkpoint.selectDirectory(directory + '/../owned'));
      assert.throws(() => checkpoint.enter(marker));
      assert.throws(() => checkpoint.persist(marker));
      checkpoint.selectDirectory(directory);
      checkpoint.enter('verification');
      checkpoint.reject();
      assert.equal(checkpoint.persist('rejection'), true);
      const path = join(directory, 'worker-failure-observation.json'),
        before = await readFile(path, 'utf8');
      checkpoint.enter('native-close');
      checkpoint.reject();
      assert.equal(checkpoint.persist('nonzero-exit'), false);
      assert.equal(await readFile(path, 'utf8'), before);
      assert.equal((await stat(path)).mode & 0o777, 0o600);
      assert.deepEqual(JSON.parse(before), {
        failureStage: 'verification',
        failureKind: 'rejection',
        validation: 'UNVERIFIED',
        releaseGate: false,
      });
      assert.equal(before.includes(directory), false);
      assert.equal(before.includes(marker), false);
      checkpoint.close();
      checkpoint.close();
      assert.throws(() => checkpoint.selectDirectory(directory));
      assert.equal(checkpoint.persist('rejection'), false);
    } finally {
      checkpoint.close();
      await rm(root, { recursive: true, force: true });
    }
  },
);

test(
  'Quality failure checkpoints copy only fixed safe counters without invoking getters or proxies',
  { skip: process.platform !== 'linux' },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-worker-quality-policy-')),
      checkpoint = createPureWorkerFailureCheckpoint();
    let invoked = 0;
    try {
      checkpoint.selectDirectory(directory);
      const valid = { droppedSpans: 1, droppedMetrics: 0, exportFailures: 0 };
      for (const value of [
        null,
        Object.create(valid),
        { ...valid, droppedSpans: -1 },
        { ...valid, droppedMetrics: 1.5 },
        { ...valid, exportFailures: Number.MAX_SAFE_INTEGER + 1 },
        Object.defineProperty({ ...valid }, 'droppedSpans', {
          get() {
            invoked++;
            return 1;
          },
        }),
        new Proxy(valid, {
          getOwnPropertyDescriptor() {
            invoked++;
            throw new Error(marker);
          },
        }),
      ])
        assert.equal(checkpoint.observeTelemetryQuality(value), false);
      assert.equal(invoked, 0);
      assert.equal(checkpoint.observeTelemetryQuality({ ...valid, privateValue: marker }), true);
      valid.droppedSpans = 0;
      assert.equal(checkpoint.observeTelemetryQuality(valid), false);
      checkpoint.enter('telemetry-quality');
      checkpoint.reject();
      assert.equal(checkpoint.persist('rejection'), true);
      const encoded = await readFile(join(directory, 'worker-failure-observation.json'), 'utf8');
      assert.ok(Buffer.byteLength(encoded) <= 512);
      assert.equal(encoded.includes(marker), false);
      assert.equal(encoded.includes(directory), false);
      assert.deepEqual(JSON.parse(encoded).telemetryQuality, {
        droppedSpans: 1,
        droppedMetrics: 0,
        exportFailures: 0,
      });
      checkpoint.close();
      assert.equal(checkpoint.observeTelemetryQuality(valid), false);
    } finally {
      checkpoint.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);

for (const [failAt, stage, kind, mode = 'BASELINE'] of [
  ['verification', 'verification', 'rejection'],
  ['completion', 'result-completion', 'rejection'],
  ['cleanup', 'native-close', 'rejection'],
  ['uncaught', 'verification', 'uncaught-exception'],
  ['telemetry', 'telemetry-quality', 'rejection', 'DETAILED'],
])
  test(
    `Actual failed worker preserves only the ${failAt} stage and still exits unsuccessfully`,
    { timeout: 15000, skip: process.platform !== 'linux' },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-worker-failure-stage-'));
      let collector;
      try {
        let endpoint = 'http://127.0.0.1:9';
        if (failAt === 'telemetry') {
          collector = createServer((request, response) => {
            request.resume();
            request.once('end', () =>
              response.writeHead(200, { 'content-type': 'application/json' }).end('{}'),
            );
          });
          await new Promise((done) => collector.listen(0, '127.0.0.1', done));
          endpoint = 'http://127.0.0.1:' + collector.address().port;
        }
        await assert.rejects(
          runSupervisedWorker(
            worker,
            {
              mode,
              fixture: { failAt, marker },
              measure: true,
              endpoint,
              sustained: { measured: false, operation: 'probe', rate: 1, batchSize: 1, directory },
            },
            { profile: 'sustained', timeoutMs: 10000, sampleIntervalMs: 50 },
          ),
          (error) => {
            assert.equal(error.code, 'ERR_BENCHMARK_WORKER');
            assert.equal(error.resource.allChildrenWaited, true);
            assert.equal(error.resource.remainingOwnedProcesses, 0);
            return true;
          },
        );
        const encoded = await readFile(join(directory, 'worker-failure-observation.json'), 'utf8');
        assert.ok(Buffer.byteLength(encoded) <= 512);
        assert.equal(encoded.includes(marker), false);
        assert.equal(encoded.includes(directory), false);
        const observed = JSON.parse(encoded),
          quality = observed.telemetryQuality;
        if (failAt === 'telemetry') {
          assert.ok(Number.isSafeInteger(quality.droppedSpans) && quality.droppedSpans >= 1);
          assert.equal(quality.droppedMetrics, 0);
          assert.equal(quality.exportFailures, 0);
          delete observed.telemetryQuality;
        }
        assert.deepEqual(observed, {
          failureStage: stage,
          failureKind: kind,
          validation: 'UNVERIFIED',
          releaseGate: false,
        });
        assert.equal(
          (await stat(join(directory, 'worker-failure-observation.json'))).mode & 0o777,
          0o600,
        );
        if (failAt === 'completion' || failAt === 'cleanup') {
          const observation = JSON.parse(
            await readFile(join(directory, 'steady-observations.json'), 'utf8'),
          );
          assert.equal(observation.validation, 'UNVERIFIED');
          assert.equal(observation.load.completed, 2);
          assert.equal(observation.load.errors, 0);
        }
      } finally {
        if (collector) {
          collector.closeAllConnections();
          await new Promise((done) => collector.close(done));
        }
        await rm(directory, { recursive: true, force: true });
      }
    },
  );

test(
  'Successful checked workers preserve their result and create no failure checkpoint',
  { timeout: 15000, skip: process.platform !== 'linux' },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-worker-failure-healthy-'));
    try {
      const result = await runSupervisedWorker(
        worker,
        {
          mode: 'BASELINE',
          fixture: { failAt: 'none', marker },
          measure: true,
          endpoint: 'http://127.0.0.1:9',
          sustained: { measured: false, operation: 'probe', rate: 1, batchSize: 1, directory },
        },
        { profile: 'sustained', timeoutMs: 10000, sampleIntervalMs: 50 },
      );
      assert.equal(result.message.ok, true);
      assert.equal(result.resource.allChildrenWaited, true);
      assert.equal(result.resource.remainingOwnedProcesses, 0);
      assert.equal(result.message.result.records[0].helperCalls, 2);
      assert.equal(result.message.result.records[0].warmupHelperCalls, 1);
      await assert.rejects(stat(join(directory, 'worker-failure-observation.json')), {
        code: 'ENOENT',
      });
      assert.equal(JSON.stringify(result.message.result).includes(marker), false);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
