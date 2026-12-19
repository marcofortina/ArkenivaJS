// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, realpath, readdir, readFile, writeFile, lstat, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, basename, resolve, join, sep } from 'node:path';
import { cpus, totalmem, platform, arch, release } from 'node:os';
import { fileURLToPath } from 'node:url';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import {
  startRoutingSustainedFixture,
  assertRoutingPrivacy,
  routingSustainedPrivateValues,
} from './routing-sustained-fixture.mjs';

const names = [
  'routing-rollout.mjs',
  'routing-rollout-corpus.mjs',
  'routing-rollout-pod.mjs',
  'routing-rollout-workload.mjs',
  'routing-rollout-worker.mjs',
  'routing-sustained-fixture.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
];
async function sources() {
  const hashes = {};
  for (const name of [...names, '../../scripts/file-capture.mjs']) {
    const captured = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe rollout source',
    );
    try {
      hashes[name.startsWith('../') ? 'scripts/file-capture.mjs' : 'tools/benchmark/' + name] =
        createHash('sha256').update(captured.bytes).digest('hex');
    } finally {
      captured.bytes.fill(0);
    }
  }
  return hashes;
}

async function version(name) {
  let directory = dirname(fileURLToPath(import.meta.resolve(name)));
  for (let depth = 0; depth < 8; depth++) {
    const path = join(directory, 'package.json');
    if ((await lstat(path).catch(() => null))?.isFile()) {
      const captured = await captureFile(path, 65536, 'Unsafe rollout dependency metadata');
      try {
        const value = JSON.parse(captured.bytes.toString('utf8'));
        if (value.name === name) return value.version;
      } finally {
        captured.bytes.fill(0);
      }
    }
    directory = dirname(directory);
  }
  throw new Error('The installed rollout dependency version is unavailable');
}

const dependencies = {};
for (const name of [
  '@arkenivajs/core',
  '@arkenivajs/api',
  '@arkenivajs/security',
  '@arkenivajs/tenant-routing',
  'fastify',
  'jose',
  'canonicalize',
])
  dependencies[name] = await version(name);

assert.deepEqual(process.argv.slice(2, 4), ['--verify', '--output']);
assert.equal(process.argv.length, 5);
assert.equal(process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE, '1');
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  requested = process.argv[4];
assert.equal(requested, resolve(requested));
const output = join(await realpath(dirname(requested)), basename(requested));
assert.ok(output !== root && !output.startsWith(root + sep));
const sourceFilesSha256 = await sources(),
  metadata = {
    scenarioId: 'tenant-routing-multi-process-rolling-registry',
    gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
    workingTreeDirty: !!execFileSync('git', ['status', '--porcelain'], {
      cwd: root,
      encoding: 'utf8',
    }).trim(),
    nodeVersion: process.version,
    sourceFilesSha256,
    hardware: {
      platform: platform(),
      arch: arch(),
      release: release(),
      cpuCount: cpus().length,
      totalMemoryBytes: totalmem(),
      containerQuotas: null,
    },
    loadProfile: {
      kind: 'finite functional requests',
      maximumSimultaneousPods: 3,
      concurrentTrafficRequests: 8,
    },
    mode: 'FRAMEWORK',
    measured: false,
    timed: false,
    startedAt: new Date().toISOString(),
    sampleCount: 0,
    runIterationCount: 1,
    percentiles: null,
    throughput: null,
    errorRate: null,
    queueDropCount: null,
    cpuDelta: null,
    rssStatistics: null,
    measurementCoverage: {
      classification: 'finite functional rollout, not a performance acceptance',
      resourceScope:
        'Each child process window after module import through physical server retirement; supervisor process tree lifetime separate and nonadditive; issuer, TLS creation and CLI parent excluded',
      unsupported: [
        'rolling capacity',
        'sustained throughput',
        'latency percentiles',
        'native policy equivalence',
        'fleet durable anti-rollback',
        'CPU/RSS per request',
        'container quotas',
      ],
    },
    environmentVersions: {
      node: process.version,
      dependencies,
      openssl: process.versions.openssl,
      registrySchema: '1.1.0',
      tls: 'TLSv1.3',
      externalServices: null,
    },
    releaseGate: false,
  };
await mkdir(output, { mode: 0o700 });
let authority, outcome, failure;
try {
  authority = await startRoutingSustainedFixture();
  outcome = await runSupervisedWorker(
    new URL('./routing-rollout-worker.mjs', import.meta.url),
    { fixture: authority.fixture, directory: output, metadata },
    { timeoutMs: 90000, sampleIntervalMs: 50 },
  );
  assert.equal(outcome.message?.ok, true);
  assert.equal(outcome.resource.allChildrenWaited, true);
  assert.equal(outcome.resource.remainingOwnedProcesses, 0);
} catch {
  failure = true;
} finally {
  try {
    await authority?.close();
  } catch {
    failure = true;
  }
}
assert.deepEqual(await sources(), sourceFilesSha256, 'Rollout source changed during verification');
const privateValues = authority ? routingSustainedPrivateValues(authority.fixture) : [];
const observations = JSON.parse(
  await readFile(join(output, 'case-observations.json'), 'utf8').catch(() =>
    JSON.stringify({ verified: false, requests: 0, status: 'PARTIAL_UNVERIFIED' }),
  ),
);
const report = {
  ...metadata,
  ...observations,
  sampleCount: observations.requests,
  supervisorResource: outcome?.resource ?? null,
  ownedFixtureCleanupComplete: !failure,
  status: !failure && observations.verified ? 'FUNCTIONAL_PROBE' : 'PARTIAL_UNVERIFIED',
  releaseGate: false,
};
assertRoutingPrivacy(report, privateValues);
await writeFile(join(output, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
  flag: 'wx',
  mode: 0o600,
});
const artifacts = await readdir(output);
assert.ok(artifacts.length <= 64);
let totalArtifactBytes = 0n;
for (const name of artifacts) {
  const path = join(output, name),
    file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let captured;
  try {
    const stat = await file.stat({ bigint: true });
    assert.ok(stat.isFile() && stat.size <= 1048576n);
    totalArtifactBytes += stat.size;
    assert.ok(totalArtifactBytes <= 4194304n);
    const same = (info) => {
      for (const field of [
        'dev',
        'ino',
        'size',
        'mode',
        'uid',
        'gid',
        'nlink',
        'mtimeNs',
        'ctimeNs',
      ])
        assert.equal(info[field], stat[field]);
    };
    same(await lstat(path, { bigint: true }));
    const bytes = Buffer.alloc(Number(stat.size));
    try {
      let position = 0;
      while (position < bytes.length) {
        const { bytesRead } = await file.read(bytes, position, bytes.length - position, position);
        assert.ok(bytesRead > 0);
        position += bytesRead;
      }
      assert.equal((await file.read(Buffer.alloc(1), 0, 1, bytes.length)).bytesRead, 0);
      same(await file.stat({ bigint: true }));
      same(await lstat(path, { bigint: true }));
      captured = { bytes };
    } catch (error) {
      bytes.fill(0);
      throw error;
    }
  } finally {
    await file.close();
  }
  try {
    assertRoutingPrivacy(captured.bytes.toString('utf8'), privateValues);
    await writeFile(
      path + '.metadata.json',
      JSON.stringify(
        {
          ...metadata,
          sampleCount:
            name === 'requests.jsonl' || name === 'report.json' || name === 'case-observations.json'
              ? observations.requests
              : 1,
          sampleCountScope:
            name === 'requests.jsonl' || name === 'report.json' || name === 'case-observations.json'
              ? 'completed request receipts in this finite scenario'
              : 'one immutable registry or lifecycle snapshot',
          status: report.status,
          artifact: name,
          timed:
            (['requests.jsonl', 'report.json', 'case-observations.json'].includes(name) &&
              observations.requests > 0) ||
            /^pod-[0-4]-stopped\.json$/.test(name),
          artifactBytes: captured.bytes.length,
          artifactSha256: createHash('sha256').update(captured.bytes).digest('hex'),
        },
        null,
        2,
      ) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
  } finally {
    captured.bytes.fill(0);
  }
}
assert.equal(failure, undefined, 'Rollout failed; retained observations remain unverified');
assert.equal(observations.verified, true);
console.log(
  JSON.stringify({
    status: 'PASS',
    requests: observations.requests,
    independentProcesses: observations.distinctChildPids,
    releaseGate: false,
  }),
);
