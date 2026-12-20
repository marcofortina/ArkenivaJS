// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mkdir, readFile, realpath } from 'node:fs/promises';
import { dirname, basename, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { cpus, arch, platform, release, totalmem } from 'node:os';
import { captureFile } from '../../scripts/file-capture.mjs';
import { startGraphqlFixture } from './graphql-fixture.mjs';
import { createGraphqlSustainedCollector } from './graphql-sustained.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { runOrder } from './http-analysis.mjs';
import {
  subscriptionArtifactMetadata,
  subscriptionFailure,
  captureSubscriptionArtifact,
  saveSubscriptionCheckpoint,
} from './graphql-subscription-evidence.mjs';

const sources = [
  'graphql-subscription.mjs',
  'fixture-admission.mjs',
  'graphql-subscription-worker.mjs',
  'graphql-subscription-evidence.mjs',
  'graphql-subscription-workload.mjs',
  'graphql-fixture.mjs',
  'graphql-sustained.mjs',
  'http-issuer.mjs',
  'gc-observer.mjs',
  'http-analysis.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
];
async function provenance() {
  const result = {};
  for (const name of sources) {
    const captured = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe subscription benchmark source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(captured.bytes).digest('hex');
    } finally {
      captured.bytes.fill(0);
    }
  }
  const helper = await captureFile(
    new URL('../../scripts/file-capture.mjs', import.meta.url),
    1048576,
    'Unsafe source capture helper',
  );
  try {
    result['scripts/file-capture.mjs'] = createHash('sha256').update(helper.bytes).digest('hex');
  } finally {
    helper.bytes.fill(0);
  }
  return result;
}

export async function subscriptionRunMetadata(kind, root, sourceFilesSha256 = {}) {
  const require = createRequire(import.meta.url),
    graphqlRequire = createRequire(import.meta.resolve('@arkenivajs/graphql'));
  const runtimeVersions = Object.fromEntries(
    ['fastify', '@fastify/rate-limit', 'mercurius', 'graphql', 'ws'].map((name) => [
      name,
      require(name + '/package.json').version,
    ]),
  );
  runtimeVersions['graphql-ws'] = graphqlRequire('graphql-ws/package.json').version;
  return subscriptionArtifactMetadata({
    kind,
    mode: 'FOUR_PROFILES',
    sourceFilesSha256,
    startedAt: new Date().toISOString(),
    gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
    workingTreeDirty:
      execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
        .length > 0,
    nodeVersion: process.version,
    runtimeVersions,
    environmentVersions: {
      node: process.version,
      openssl: process.versions.openssl,
      ...runtimeVersions,
    },
    hardware: {
      cpuModel: cpus()[0]?.model ?? null,
      logicalCpus: cpus().length,
      memoryBytes: totalmem(),
      architecture: arch(),
      platform: platform(),
      kernel: release(),
    },
    runner: {
      type: 'local-process',
      virtualization: null,
      containerLimits: null,
      affinity: null,
      governor: null,
      controlledNoiseGuarantee: null,
    },
    classification: kind === 'sustained' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: kind === 'sustained',
    productionMeasurement: false,
    loadProfile: {
      kind,
      connections: 100,
      idleWindowMilliseconds: kind === 'sustained' ? 1000 : 100,
      warmupSeconds: kind === 'sustained' ? 60 : 0,
      measuredSeconds: kind === 'sustained' ? 180 : 0,
      deliveryRounds: kind === 'sustained' ? 180 : kind === 'smoke' ? 20 : 3,
      roundsPerSecond: kind === 'sustained' ? 1 : null,
      scheduling:
        kind === 'sustained'
          ? 'paced closed round with100independentreceipts'
          : 'sequential closed rounds',
      expectedNegativeSourceDrops: 1,
    },
  });
}

/** Explicitly test-only WSS foundation; every completed profile survives subsequent failure. */
export async function runGraphqlSubscription(args) {
  assert.ok(args.length === 2 && ['--verify', '--smoke', '--sustained'].includes(args[0]));
  const kind = args[0].slice(2),
    root = await realpath(fileURLToPath(new URL('../../', import.meta.url)));
  if (kind !== 'verify') assert.equal(process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE, '1');
  assert.equal(resolve(args[1]), args[1]);
  const parent = await realpath(dirname(args[1])),
    directory = resolve(parent, basename(args[1]));
  assert.ok(directory !== root && !directory.startsWith(root + sep));
  await mkdir(directory, { mode: 0o700 });
  const sourceFilesSha256 = await provenance(),
    metadata = await subscriptionRunMetadata(kind, root, sourceFilesSha256);
  await saveSubscriptionCheckpoint(directory, 'campaign-start.json', metadata, {
    status: 'UNVERIFIED',
  });
  let authority,
    collector,
    failure,
    stage = 'authority';
  const profiles = [];
  try {
    authority = await startGraphqlFixture();
    collector = await createGraphqlSustainedCollector([
      ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
      'subscription($slow:Boolean!){ counterChanged(slow:$slow) }',
    ]);
    for (const { mode } of runOrder(1, 137)) {
      const profileDirectory = resolve(directory, mode),
        profileMetadata = { ...metadata, mode, startedAt: new Date().toISOString() };
      await mkdir(profileDirectory, { mode: 0o700 });
      await saveSubscriptionCheckpoint(profileDirectory, 'profile-start.json', profileMetadata, {
        status: 'UNVERIFIED',
      });
      stage = mode + '-worker';
      let observed, protocol, profileFailure;
      await collector.begin(profileDirectory);
      try {
        observed = await runSupervisedWorker(
          new URL('./graphql-subscription-worker.mjs', import.meta.url),
          {
            mode,
            kind,
            fixture: authority.fixture,
            directory: profileDirectory,
            endpoint: collector.endpoint,
            metadata: profileMetadata,
          },
          {
            profile: kind === 'sustained' ? 'sustained' : 'standard',
            timeoutMs: kind === 'sustained' ? 290000 : 30000,
            sampleIntervalMs: kind === 'sustained' ? 50 : 20,
          },
        );
      } catch (error) {
        profileFailure = subscriptionFailure(stage, error);
      } finally {
        try {
          protocol = await collector.end();
        } catch (error) {
          profileFailure ??= subscriptionFailure(mode + '-collector', error);
        }
      }
      const result = observed?.message?.result ?? null;
      const artifacts = [];
      try {
        if (result?.raw)
          artifacts.push(
            await captureSubscriptionArtifact(profileDirectory, mode + '-delivery.jsonl', 2097152),
          );
        artifacts.push({
          ...(await captureSubscriptionArtifact(profileDirectory, 'otlp.jsonl', 34603008)),
          format: 'stock-otlp-json-lines',
          sampleCount: protocol?.receivedBodies ?? null,
          sampleUnit: 'SDK export bodies',
        });
        for (const member of result?.instrumentation?.members ?? [])
          artifacts.push({
            ...member,
            file: 'usage/' + member.file,
            format: 'public-metering-event-v1-json-lines',
            sampleCount: member.rows,
            sampleUnit: 'metering events',
          });
      } catch (error) {
        profileFailure ??= subscriptionFailure(mode + '-artifact-capture', error);
      }
      const checkpoint = await saveSubscriptionCheckpoint(
        profileDirectory,
        'profile-observations.json',
        profileMetadata,
        {
          status: 'UNVERIFIED',
          controllerAccepted: false,
          result,
          processTreeResource: observed?.resource ?? null,
          collector: protocol ?? null,
          artifacts,
          failure: profileFailure ?? null,
          sampleCount: result?.sampleCount ?? 0,
          resource: result?.resource ?? null,
        },
      );
      profiles.push(checkpoint);
      await saveSubscriptionCheckpoint(
        profileDirectory,
        'artifact-bindings.json',
        profileMetadata,
        {
          status: 'UNVERIFIED',
          controllerAccepted: false,
          sampleCount: result?.sampleCount ?? 0,
          resource: result?.resource ?? null,
          artifacts,
        },
      );
      assert.equal(profileFailure, undefined, 'The owned profile did not complete');
      assert.equal(protocol.failures, 0);
      assert.equal(observed.message?.ok, true, 'The owned subscription worker transport failed');
      assert.equal(result.verified, true, 'The owned subscription profile failed its gates');
      assert.equal(observed.resource.allChildrenWaited, true);
      assert.equal(observed.resource.remainingOwnedProcesses, 0);
      assert.equal(observed.resource.descendantDiscoveryQuality.inaccessibleReads, 0);
      assert.equal(observed.resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
      assert.equal(observed.resource.rssReadQuality.allObservedReadsAccessible, true);
      assert.equal(result.raw.file, mode + '-delivery.jsonl');
      const encoded = await readFile(resolve(profileDirectory, result.raw.file));
      assert.ok(encoded.length <= 2097152);
      assert.equal(encoded.length, result.raw.bytes);
      assert.equal(createHash('sha256').update(encoded).digest('hex'), result.raw.sha256);
      const rows = encoded
        .toString()
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      assert.equal(rows.length, result.measuredPhase.actualDeliveries);
      assert.equal(rows.length, result.raw.rows);
      const identities = new Set();
      for (const row of rows) {
        assert.deepEqual(Object.keys(row), ['connection', 'event', 'latencyMs']);
        assert.ok(
          Number.isSafeInteger(row.connection) && row.connection >= 0 && row.connection < 100,
        );
        assert.ok(
          Number.isSafeInteger(row.event) &&
            row.event >= 0 &&
            row.event < result.measuredPhase.rounds,
        );
        assert.ok(Number.isFinite(row.latencyMs) && row.latencyMs >= 0);
        const key = row.connection + ':' + row.event;
        assert.equal(identities.has(key), false);
        identities.add(key);
      }
      await saveSubscriptionCheckpoint(profileDirectory, 'profile-accepted.json', profileMetadata, {
        status: 'UNVERIFIED',
        controllerAccepted: true,
        sampleCount: result.sampleCount,
        percentiles: result.percentiles,
        throughput: result.throughput,
        errorRate: result.errorRate,
        resource: result.resource,
        queueDropCount: result.queueDropCount,
        artifacts,
      });
      checkpoint.controllerAccepted = true;
    }
  } catch (error) {
    failure = subscriptionFailure(stage, error);
  } finally {
    try {
      await collector?.close();
    } catch (error) {
      failure ??= subscriptionFailure('collector-cleanup', error);
    }
    try {
      await authority?.close();
    } catch (error) {
      failure ??= subscriptionFailure('authority-cleanup', error);
    }
  }
  try {
    assert.deepEqual(await provenance(), sourceFilesSha256);
  } catch (error) {
    failure ??= subscriptionFailure('source-continuity', error);
  }
  if (failure) {
    await saveSubscriptionCheckpoint(directory, 'campaign-UNVERIFIED.json', metadata, {
      status: 'PARTIAL_UNVERIFIED',
      failure,
      profiles,
      sampleCount: profiles.reduce((sum, row) => sum + row.sampleCount, 0),
    });
    throw new Error('GraphQL subscription comparison failed; retained profiles remain unverified');
  }
  await saveSubscriptionCheckpoint(directory, 'report.json', metadata, {
    status: kind === 'sustained' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    profiles,
    sampleCount: profiles.reduce((sum, row) => sum + row.sampleCount, 0),
    repetitions: 1,
    limitations:
      'Test-only local source; no sharedNATS/production/two-pod, kernel send-buffer saturation, policy-equivalent overhead, per-tenant/per-connection CPU/RAM, five-repeat/hoursoak or calibrated release claim. Native has no periodic idle revalidation. Shared module/native preloads and owned clients/server belong to the child, issuer/collector parent excluded. Raw fsync/capture overhead is included in worker phases.',
  });
  return {
    profiles: 4,
    actualRetainedDeliveries: profiles.reduce((sum, profile) => sum + profile.sampleCount, 0),
    kind,
    classification: kind === 'sustained' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: kind === 'sustained',
    timed: profiles.some((profile) => profile.timed),
    releaseGate: false,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runGraphqlSubscription(process.argv.slice(2)).then(
    (result) => console.log(JSON.stringify(result)),
    () => {
      console.error('GraphQL subscription comparison failed; retain private UNVERIFIED evidence');
      process.exitCode = 1;
    },
  );
