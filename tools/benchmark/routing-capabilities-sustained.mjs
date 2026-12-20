// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, writeFile, realpath, lstat } from 'node:fs/promises';
import { join, dirname, basename, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cpus, arch, platform, release, totalmem } from 'node:os';
import { captureFile } from '../../scripts/file-capture.mjs';
import {
  startRoutingSustainedFixture,
  routingSustainedPrivateValues,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';
import { createGraphqlSustainedCollector } from './graphql-sustained.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import {
  capabilityModes,
  capabilityPlan,
  capabilityMetadata,
} from './routing-capabilities-sustained-policy.mjs';
import {
  capabilityArtifactData,
  capabilityCheckpoint,
  capabilitySdkHttpCount,
} from './routing-capabilities-sustained-evidence.mjs';
import { upstreamFailure } from './routing-upstream-evidence.mjs';

const sourceNames = [
  'routing-capabilities-sustained.mjs',
  'fixture-admission.mjs',
  'routing-capabilities-sustained-policy.mjs',
  'routing-capabilities-sustained-workload.mjs',
  'routing-capabilities-sustained-worker.mjs',
  'routing-capabilities-sustained-evidence.mjs',
  'routing-capabilities-workload.mjs',
  'routing-workload.mjs',
  'routing-sustained-policy.mjs',
  'routing-sustained-fixture.mjs',
  'routing-upstream-evidence.mjs',
  'routing-upstream-fixture.mjs',
  'graphql-h2-evidence.mjs',
  'graphql-sustained.mjs',
  'graphql-sustained-fixture.mjs',
  'graphql-sustained-policy.mjs',
  'sql-query-workload.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'http-analysis.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
  '../../scripts/file-capture.mjs',
  '../../packages/tenant-routing/dist/plugin.js',
  '../../packages/tenant-routing/dist/usage.js',
];
async function sources() {
  const result = {};
  for (const name of sourceNames) {
    const url = new URL(name, import.meta.url),
      captured = await captureFile(url, 1048576, 'Unsafe capability benchmark source');
    try {
      result[fileURLToPath(url).slice(fileURLToPath(new URL('../../', import.meta.url)).length)] =
        createHash('sha256').update(captured.bytes).digest('hex');
    } finally {
      captured.bytes.fill(0);
    }
  }
  return result;
}

async function version(name) {
  let directory = dirname(fileURLToPath(import.meta.resolve(name)));
  for (let depth = 0; depth < 8; depth++) {
    const path = join(directory, 'package.json');
    if ((await lstat(path).catch(() => null))?.isFile()) {
      const captured = await captureFile(path, 65536, 'Unsafe capability dependency metadata');
      try {
        const value = JSON.parse(captured.bytes.toString('utf8'));
        if (value.name === name) return value.version;
      } finally {
        captured.bytes.fill(0);
      }
    }
    directory = dirname(directory);
  }
  throw new Error('Actual capability dependency version is unavailable');
}
export async function runCapabilityComparison(args) {
  const plan = capabilityPlan(args);
  if (plan.kind !== 'verify') assert.equal(process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE, '1');
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url)));
  assert.equal(plan.output, resolve(plan.output));
  const directory = join(await realpath(dirname(plan.output)), basename(plan.output));
  assert.ok(directory !== root && !directory.startsWith(root + sep));
  const versions = {};
  for (const name of ['fastify', '@fastify/rate-limit', 'jose', 'canonicalize'])
    versions[name] = await version(name);
  const metadata = capabilityMetadata({
    mode: 'FOUR_PROFILES',
    planKind: plan.kind,
    gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
    workingTreeDirty: !!execFileSync('git', ['status', '--porcelain'], {
      cwd: root,
      encoding: 'utf8',
    }).trim(),
    nodeVersion: process.version,
    sourceFilesSha256: await sources(),
    environmentVersions: {
      node: process.version,
      openssl: process.versions.openssl,
      ...versions,
    },
    hardware: {
      logicalCpus: cpus().length,
      memoryBytes: totalmem(),
      arch: arch(),
      platform: platform(),
      kernel: release(),
      quotas: null,
    },
    loadProfile: {
      visible: plan.visible,
      offeredRps: plan.rate,
      concurrency: plan.concurrency,
      warmupSeconds: plan.warmupSeconds,
      steadySeconds: plan.measuredSeconds,
      tenantSelection: 'owned primary only',
    },
    startedAt: new Date().toISOString(),
  });
  await mkdir(directory, { mode: 0o700 });
  const profiles = [],
    cleanupErrors = [];
  let authority,
    collector,
    failure,
    stage = 'setup';
  try {
    authority = await startRoutingSustainedFixture();
    collector = await createGraphqlSustainedCollector(
      routingSustainedPrivateValues(authority.fixture),
    );
    for (const mode of capabilityModes) {
      stage = mode;
      const output = join(directory, mode);
      await mkdir(output, { mode: 0o700 });
      const current = { ...metadata, mode, startedAt: new Date().toISOString() };
      await capabilityCheckpoint(output, 'profile-start.json', current, {}, authority.fixture);
      let observed, exports, profileFailure, result;
      await collector.begin(output);
      try {
        observed = await runSupervisedWorker(
          new URL('./routing-capabilities-sustained-worker.mjs', import.meta.url),
          {
            fixture: authority.fixture,
            plan,
            directory: output,
            mode,
            endpoint: collector.endpoint,
            metadata: current,
          },
          {
            profile: plan.kind === 'measure' ? 'sustained' : 'standard',
            timeoutMs: plan.kind === 'measure' ? 300000 : 60000,
            sampleIntervalMs: 50,
          },
        );
      } catch (error) {
        profileFailure = upstreamFailure(mode, error);
      } finally {
        try {
          exports = await collector.end();
        } catch (error) {
          profileFailure ??= upstreamFailure(mode + '-collector', error);
        }
      }
      try {
        const captured = await captureFile(
          join(output, 'worker-observations.json'),
          1048576,
          'Unsafe capability worker result',
        );
        try {
          result = JSON.parse(captured.bytes.toString('utf8'));
        } finally {
          captured.bytes.fill(0);
        }
      } catch (error) {
        profileFailure ??= upstreamFailure(mode + '-observations', error);
      }
      const artifacts = [];
      try {
        for (const phase of ['warmup', 'steady']) {
          const { data, ...artifact } = await capabilityArtifactData(
            join(output, phase),
            'latency.jsonl',
            16777216,
          );
          assertRoutingPrivacy(
            data.toString('utf8'),
            routingSustainedPrivateValues(authority.fixture),
          );
          data.fill(0);
          artifacts.push({ ...artifact, file: phase + '/' + artifact.file });
          await writeFile(
            join(output, phase, 'latency.jsonl.metadata.json'),
            JSON.stringify(
              capabilityMetadata(current, {
                artifact,
                timed: result?.[phase]?.timed ?? false,
                sampleCount: result?.[phase]?.sampleCount ?? 0,
                result: result?.[phase]?.result,
                resource: result?.[phase]?.resource,
                status: 'UNVERIFIED',
              }),
              null,
              2,
            ) + '\n',
            { flag: 'wx', mode: 0o600 },
          );
        }
        const { data, ...artifact } = await capabilityArtifactData(output, 'otlp.jsonl', 34603008);
        assertRoutingPrivacy(
          data.toString('utf8'),
          routingSustainedPrivateValues(authority.fixture),
        );
        data.fill(0);
        artifacts.push(artifact);
        await writeFile(
          join(output, 'otlp.jsonl.metadata.json'),
          JSON.stringify(
            capabilityMetadata(current, {
              artifact,
              sampleCount: exports?.receivedBodies ?? 0,
              sampleUnit: 'stock SDK export bodies',
              status: 'UNVERIFIED',
            }),
            null,
            2,
          ) + '\n',
          { flag: 'wx', mode: 0o600 },
        );
        for (const label of ['main', 'overflow'])
          for (const member of (label === 'main' ? result?.usage : result?.overflowUsage)
            ?.members ?? []) {
            artifacts.push({ ...member, file: label + '/' + member.file });
            await writeFile(
              join(output, label, member.file + '.metadata.json'),
              JSON.stringify(
                capabilityMetadata(current, {
                  artifact: member,
                  sampleCount: null,
                  sampleUnit: 'stock metering event records; exact total in worker observations',
                  status: 'UNVERIFIED',
                }),
                null,
                2,
              ) + '\n',
              { flag: 'wx', mode: 0o600 },
            );
          }
      } catch (error) {
        profileFailure ??= upstreamFailure(mode + '-artifact-capture', error);
      }
      let actualSdkHttpCount;
      try {
        assert.equal(observed?.message?.ok, true);
        assert.equal(result.accepted, true);
        assert.equal(observed.resource.allChildrenWaited, true);
        assert.equal(observed.resource.remainingOwnedProcesses, 0);
        assert.equal(exports.failures, 0);
        const instrumented = ['STANDARD', 'DETAILED'].includes(mode);
        actualSdkHttpCount = await capabilitySdkHttpCount(output);
        assert.equal(
          actualSdkHttpCount,
          instrumented ? result.http.finished + result.overflowHttp.finished : 0,
        );
        if (instrumented) {
          assert.ok(exports.metricNames.length > 0);
          const spans = result.sdk.sdk.spansStarted + result.overflowSdk.sdk.spansStarted;
          if (!spans) assert.equal(exports.spans, 0);
          else if (mode === 'DETAILED') assert.equal(exports.spans, spans);
        } else assert.equal(exports.receivedBodies, 0);
      } catch (error) {
        profileFailure ??= upstreamFailure(mode + '-acceptance', error);
      }
      const profile = await capabilityCheckpoint(
        output,
        'profile-observations.json',
        current,
        {
          accepted: !profileFailure,
          status: profileFailure ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
          timed: result?.timed ?? false,
          sampleCount: result?.sampleCount ?? 0,
          result: result ?? null,
          supervisorResource: observed?.resource ?? null,
          exports: exports ?? null,
          actualSdkHttpCount: actualSdkHttpCount ?? null,
          artifacts,
          failure: profileFailure ?? null,
        },
        authority.fixture,
      );
      profiles.push(profile);
      if (profileFailure)
        throw Object.assign(new Error('Capabilities comparison failed'), {
          code: profileFailure.code,
        });
    }
  } catch (error) {
    failure = upstreamFailure(stage, error);
  } finally {
    for (const [name, close] of [
      ['collector', () => collector?.close()],
      ['authority', () => authority?.close()],
    ])
      try {
        await close();
      } catch (error) {
        cleanupErrors.push(upstreamFailure(name + '-cleanup', error));
      }
  }
  try {
    assert.deepEqual(await sources(), metadata.sourceFilesSha256);
  } catch (error) {
    failure ??= upstreamFailure('source-continuity', error);
  }
  const report = capabilityMetadata(metadata, {
    accepted: !failure && !cleanupErrors.length,
    status: failure || cleanupErrors.length ? 'PARTIAL_UNVERIFIED' : 'FUNCTIONAL_PROBE',
    timed: profiles.some((value) => value.timed),
    sampleCount: profiles.reduce((sum, value) => sum + value.sampleCount, 0),
    profiles,
    failure: failure ?? null,
    cleanupErrors,
  });
  assertRoutingPrivacy(report, authority ? routingSustainedPrivateValues(authority.fixture) : []);
  await writeFile(join(directory, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
    flag: 'wx',
    mode: 0o600,
  });
  assert.equal(
    report.accepted,
    true,
    'Capability comparison failed; private checkpoints remain unverified',
  );
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const report = await runCapabilityComparison(process.argv.slice(2));
  console.log(
    JSON.stringify({
      status: 'PASS',
      profiles: report.profiles.length,
      sampleCount: report.sampleCount,
      classification: report.classification,
      measured: report.measured,
      releaseGate: false,
    }),
  );
}
