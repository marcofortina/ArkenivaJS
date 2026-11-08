// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm, access, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile, fork } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { startGraphqlFixture } from '../graphql-fixture.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import {
  createSubscriptionServer,
  createSubscriptionClient,
} from '../graphql-subscription-workload.mjs';
import { runGraphqlSubscriptionWorker } from '../graphql-subscription-worker.mjs';
import { subscriptionRunMetadata } from '../graphql-subscription.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));

test(
  'Actual public small-file rotation preserves every WSS usage parent and child across owned members',
  { timeout: 20000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-rotation-')),
      authority = await startGraphqlFixture(),
      clients = [];
    let server, collector;
    try {
      collector = await createGraphqlSustainedCollector([
        authority.fixture.token,
        authority.fixture.otherTenantToken,
      ]);
      await collector.begin(directory);
      server = await createSubscriptionServer(authority.fixture, 'DETAILED', collector.endpoint, {
        usageRotation: { maxFileBytes: 65536, retainedFiles: 16 },
        evidenceDirectory: directory,
      });
      for (let index = 0; index < 40; index++) {
        const client = await createSubscriptionClient(server, authority.fixture, index % 2);
        clients.push(client);
        client.start();
      }
      await server.source.ready(40);
      for (let sequence = 0; sequence < 2; sequence++) {
        const receipts = clients.map((client, index) => client.expect(sequence * 2 + (index % 2)));
        await server.publish(0, sequence * 2);
        await server.publish(1, sequence * 2 + 1);
        await Promise.all(receipts);
      }
      await Promise.all(clients.map((client) => client.close()));
      await server.source.ready(0);
      await server.retired();
      const usage = await server.instrumentation();
      assert.equal(usage.connectionParents, 40);
      assert.equal(usage.sourceChildren, 40);
      assert.equal(usage.eventChildren, 80);
      assert.equal(usage.rows, 160);
      assert.ok(usage.members.length >= 2 && usage.bytes > 65536);
      assert.deepEqual(usage.meterQuality, { activeSessions: 0, queueDepth: 0, dropped: 0 });
      for (const member of usage.members) {
        const bytes = await readFile(join(directory, 'usage', member.file));
        assert.equal(bytes.length, member.bytes);
        assert.equal(createHash('sha256').update(bytes).digest('hex'), member.sha256);
      }
      await server.close();
      assert.equal((await collector.end()).failures, 0);
    } finally {
      try {
        await Promise.allSettled(clients.map((client) => client.close()));
      } finally {
        try {
          await server?.close();
        } finally {
          try {
            await collector?.close();
          } finally {
            await authority.close();
            await rm(directory, { recursive: true, force: true });
          }
        }
      }
    }
  },
);

test(
  'A real SDK export rejection after deliveries preserves numeric raw receipts and finalized resources',
  { timeout: 20000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-partial-')),
      authority = await startGraphqlFixture();
    let requests = 0;
    const collector = createServer((request, response) => {
      request.resume();
      request.once('end', () => {
        requests++;
        response.writeHead(500).end();
      });
    });
    await new Promise((resolve) => collector.listen(0, '127.0.0.1', resolve));
    try {
      const metadata = { ...(await subscriptionRunMetadata('verify', root)), mode: 'DETAILED' };
      const result = await runGraphqlSubscriptionWorker({
        kind: 'verify',
        mode: 'DETAILED',
        fixture: authority.fixture,
        directory,
        endpoint: 'http://127.0.0.1:' + collector.address().port,
        metadata,
      });
      assert.equal(result.verified, false);
      assert.equal(result.status, 'PARTIAL_UNVERIFIED');
      assert.equal(result.failure.stage, 'delivery');
      assert.ok(requests > 0);
      assert.equal(result.sampleCount, 100);
      assert.equal(result.raw.rows, 100);
      const raw = await readFile(join(directory, result.raw.file));
      assert.equal(createHash('sha256').update(raw).digest('hex'), result.raw.sha256);
      assert.equal(raw.toString().trim().split('\n').length, 100);
      assert.ok(result.resource.elapsedMs > 0);
      assert.equal(result.resource.gcDelivery.observerDisconnected, true);
      assert.equal(result.physicalRetirement.serverConnections, 0);
      assert.equal(result.physicalRetirement.clientConnections, 0);
      const retained = JSON.parse(await readFile(join(directory, 'worker-result.json'), 'utf8'));
      for (const key of [
        'scenarioId',
        'gitSha',
        'nodeVersion',
        'hardware',
        'loadProfile',
        'mode',
        'startedAt',
        'environmentVersions',
        'sampleCount',
        'runIterationCount',
        'measurementCoverage',
      ])
        assert.ok(Object.hasOwn(retained, key));
      assert.equal(retained.sampleCount, 100);
      assert.equal(retained.measured, false);
      assert.equal(retained.resource.gcDelivery.observerDisconnected, true);
    } finally {
      collector.closeAllConnections();
      await new Promise((resolve) => collector.close(resolve));
      await authority.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'A later parent checkpoint write failure preserves prior profiles and source-bound partial evidence',
  { timeout: 45000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-parent-failure-')),
      output = join(directory, 'output'),
      preload = join(directory, 'owned-failure.mjs');
    try {
      await writeFile(
        preload,
        `
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
const original = fs.promises.writeFile;
let injected = false;
fs.promises.writeFile = function(path, ...args) {
  if (!injected && path === ${JSON.stringify(join(output, 'STANDARD', 'artifact-bindings.json'))}) {
    injected = true;
    fs.writeFileSync(path, 'owned exclusive-create failure control', { flag: 'wx', mode: 0o600 });
  }
  return Reflect.apply(original, this, [path, ...args]);
};
syncBuiltinESMExports();
`,
        { mode: 0o600, flag: 'wx' },
      );
      await assert.rejects(
        promisify(execFile)(
          process.execPath,
          [
            '--import',
            preload,
            fileURLToPath(new URL('../graphql-subscription.mjs', import.meta.url)),
            '--verify',
            output,
          ],
          { timeout: 40000, maxBuffer: 65536 },
        ),
        (error) => error.code === 1,
      );
      await assert.rejects(access(join(output, 'report.json')), { code: 'ENOENT' });
      const failure = JSON.parse(await readFile(join(output, 'campaign-UNVERIFIED.json'), 'utf8'));
      assert.equal(failure.status, 'PARTIAL_UNVERIFIED');
      assert.equal(failure.profiles.length, 2);
      assert.equal(failure.profiles[0].controllerAccepted, true);
      assert.equal(failure.profiles[1].controllerAccepted, false);
      assert.equal(failure.sampleCount, 600);
      assert.equal(failure.failure.code, 'EEXIST');
      for (const mode of ['FRAMEWORK', 'STANDARD']) {
        const saved = JSON.parse(
          await readFile(join(output, mode, 'profile-observations.json'), 'utf8'),
        );
        assert.equal(saved.sampleCount, 300);
        assert.equal(saved.result.resource.gcDelivery.observerDisconnected, true);
        assert.equal(saved.processTreeResource.remainingOwnedProcesses, 0);
        assert.equal(saved.result.gitSha, failure.gitSha);
        assert.deepEqual(saved.sourceFilesSha256, failure.sourceFilesSha256);
        assert.equal(
          (await readFile(join(output, mode, mode + '-delivery.jsonl'), 'utf8')).trim().split('\n')
            .length,
          300,
        );
      }
      assert.equal(
        await readFile(join(output, 'STANDARD', 'artifact-bindings.json'), 'utf8'),
        'owned exclusive-create failure control',
      );
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'Actual late JSONL lock cleanup denial preserves completed raw data and separate primary/cleanup causes',
  { timeout: 20000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-cleanup-failure-')),
      authority = await startGraphqlFixture(),
      preload = join(directory, 'owned-cleanup.mjs');
    let collector, child;
    try {
      await writeFile(
        preload,
        `
import fs from 'node:fs';
import { dirname } from 'node:path';
import { syncBuiltinESMExports } from 'node:module';
const original = fs.promises.unlink;
const ownedUsagePrefix = ${JSON.stringify(join(tmpdir(), 'arkenivajs-subscription-usage-'))};
let injected = false;
fs.promises.unlink = async function(path, ...args) {
  if (!injected && typeof path === 'string' && path.startsWith(ownedUsagePrefix) && path.endsWith('/usage.jsonl.lock')) {
    injected = true;
    const parent = dirname(path);
    fs.chmodSync(parent, 0o500);
    try { return await Reflect.apply(original, this, [path, ...args]); }
    finally { fs.chmodSync(parent, 0o700); }
  }
  return Reflect.apply(original, this, [path, ...args]);
};
syncBuiltinESMExports();
`,
        { flag: 'wx', mode: 0o600 },
      );
      collector = await createGraphqlSustainedCollector([
        authority.fixture.token,
        authority.fixture.otherTenantToken,
      ]);
      await collector.begin(directory);
      const metadata = { ...(await subscriptionRunMetadata('verify', root)), mode: 'DETAILED' };
      child = fork(new URL('../graphql-subscription-worker.mjs', import.meta.url), [], {
        execArgv: ['--import', preload],
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
        serialization: 'advanced',
      });
      let message;
      child.once('message', (value) => {
        message = value;
      });
      const completed = new Promise((resolve, reject) => {
        child.once('close', (code) =>
          code === 0
            ? resolve()
            : reject(new Error('Owned cleanup child failed before its retained result')),
        );
        child.once('error', reject);
      });
      child.send({
        kind: 'verify',
        mode: 'DETAILED',
        fixture: authority.fixture,
        directory,
        endpoint: collector.endpoint,
        metadata,
      });
      await completed;
      assert.equal(message?.ok, true);
      const result = message.result;
      assert.equal(result.verified, false);
      assert.equal(result.failure.stage, 'physical-close');
      assert.ok(result.failure.causeCodes.includes('EACCES'));
      assert.ok(result.cleanupFailures.some((failure) => failure.causeCodes.includes('EACCES')));
      assert.equal(result.classification, 'FUNCTIONAL_PROBE');
      assert.equal(result.measured, false);
      assert.equal(result.timed, true);
      assert.equal(result.releaseGate, false);
      assert.equal(result.sampleCount, 300);
      assert.ok(result.resource.elapsedMs > 0);
      assert.equal(result.resource.gcDelivery.observerDisconnected, true);
      const raw = await readFile(join(directory, result.raw.file));
      assert.equal(raw.toString().trim().split('\n').length, 300);
      assert.equal(createHash('sha256').update(raw).digest('hex'), result.raw.sha256);
      assert.equal(result.physicalRetirement.serverConnections, 0);
      assert.equal(result.physicalRetirement.clientConnections, 0);
      assert.equal((await collector.end()).failures, 0);
    } finally {
      if (child && child.exitCode === null) {
        const retired = new Promise((resolve) => child.once('close', resolve));
        child.kill('SIGKILL');
        await retired;
      }
      try {
        await collector?.close();
      } finally {
        await authority.close();
        await rm(directory, { recursive: true, force: true });
      }
    }
  },
);

test(
  'Actual WSS smoke keeps all 8000 deliveries as timed functional observations without measurement eligibility',
  { timeout: 60000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-wss-qualification-'));
    try {
      const output = join(directory, 'smoke');
      const observed = await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../graphql-subscription.mjs', import.meta.url)), '--smoke', output],
        {
          timeout: 55000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE: '1' },
        },
      );
      const summary = JSON.parse(observed.stdout);
      assert.equal(summary.actualRetainedDeliveries, 8000);
      assert.equal(summary.classification, 'FUNCTIONAL_PROBE');
      assert.equal(summary.measured, false);
      assert.equal(summary.timed, true);
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.sampleCount, 8000);
      for (const profile of report.profiles) {
        assert.equal(profile.sampleCount, 2000);
        assert.equal(profile.measured, false);
        assert.equal(profile.timed, true);
        assert.equal(profile.result.measured, false);
        assert.equal(profile.result.timed, true);
        assert.equal(profile.result.physicalRetirement.clientConnections, 0);
        assert.equal(profile.result.physicalRetirement.serverConnections, 0);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
