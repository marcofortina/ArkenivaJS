// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mkdir, readFile, realpath, writeFile, lstat } from 'node:fs/promises';
import { dirname, basename, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpus, arch, platform, release } from 'node:os';
import { createRequire } from 'node:module';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { createGraphqlSustainedCollector } from './graphql-sustained.mjs';
import { graphqlH2Plan } from './graphql-h2-policy.mjs';
import {
  graphqlH2ArtifactMetadata,
  saveGraphqlH2ArtifactMetadata,
  captureGraphqlH2Artifact,
  captureGraphqlH2Usage,
} from './graphql-h2-evidence.mjs';
import {
  createGraphqlH2Fixture,
  graphqlH2Modes,
  graphqlH2PrivateValues,
} from './graphql-h2-workload.mjs';

const names = [
  'graphql-h2.mjs',
  'fixture-admission.mjs',
  'graphql-h2-policy.mjs',
  'graphql-h2-evidence.mjs',
  'graphql-h2-workload.mjs',
  'graphql-h2-client.mjs',
  'graphql-h2-worker.mjs',
  'graphql-sustained-policy.mjs',
  'routing-sustained-policy.mjs',
  'graphql-sustained.mjs',
  'graphql-sustained-fixture.mjs',
  'sql-query-workload.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
  'http-analysis.mjs',
];
const require = createRequire(import.meta.url);
async function hashes() {
  const result = {};
  for (const name of names) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe GraphQL H2 source',
    );
    try {
      result['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return result;
}

export async function graphqlH2RunMetadata(
  plan,
  workspace = fileURLToPath(new URL('../../', import.meta.url)),
) {
  const gitSha = execFileSync('/usr/bin/git', ['rev-parse', 'HEAD'], {
      cwd: workspace,
      encoding: 'utf8',
    }).trim(),
    workingTreeDirty =
      execFileSync('/usr/bin/git', ['status', '--porcelain'], {
        cwd: workspace,
        encoding: 'utf8',
      }).trim().length > 0;
  const sourceFilesSha256 = await hashes(),
    startedAt = new Date().toISOString();
  return {
    scenarioId: 'graphql-tls-' + plan.transport + '-scalar',
    kind: plan.kind,
    gitSha,
    workingTreeDirty,
    sourceFilesSha256,
    nodeVersion: process.version,
    startedAt,
    hardware: {
      cpu: cpus()[0]?.model ?? null,
      cpuCount: cpus().length,
      architecture: arch(),
      os: platform(),
      kernel: release(),
      cpuMax: await readFile('/sys/fs/cgroup/cpu.max', 'utf8').then(
        (value) => value.trim(),
        () => null,
      ),
      memoryMax: await readFile('/sys/fs/cgroup/memory.max', 'utf8').then(
        (value) => value.trim(),
        () => null,
      ),
      pidsMax: await readFile('/sys/fs/cgroup/pids.max', 'utf8').then(
        (value) => value.trim(),
        () => null,
      ),
    },
    environmentVersions: {
      node: process.version,
      openssl: process.versions.openssl,
      fastify: require('fastify/package.json').version,
      '@fastify/rate-limit': require('@fastify/rate-limit/package.json').version,
      mercurius: require('mercurius/package.json').version,
      graphql: require('graphql/package.json').version,
    },
    loadProfile: {
      kind: 'fixed-offered-rate',
      transport: plan.transport,
      rate: plan.rate,
      concurrency: plan.concurrency,
      warmupSeconds: plan.warmupSeconds,
      steadySeconds: plan.measuredSeconds,
      maxObservationsPerWindow: plan.maxObservations,
      maxRawBytes: plan.maxRawBytes,
      connectionReuse: false,
    },
  };
}

/** Functional controls precede each fixed offered-load profile; failed evidence is never relabeled. */
export async function runGraphqlH2(args) {
  const plan = graphqlH2Plan(args);
  if (plan.kind !== 'verify')
    assert.equal(
      process.env.ARKENIVA_GRAPHQL_H2_DISPOSABLE,
      '1',
      'GraphQL H2 traffic requires an explicitly disposable runner',
    );
  const workspace = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    parent = await realpath(dirname(plan.output)),
    output = resolve(parent, basename(plan.output));
  assert.ok(output !== workspace && !output.startsWith(workspace + sep));
  await mkdir(output, { mode: 0o700 });
  const metadata = await graphqlH2RunMetadata(plan, workspace),
    sourceFilesSha256 = metadata.sourceFilesSha256;
  const profiles = [];
  let authority, collector;
  try {
    authority = await createGraphqlH2Fixture();
    collector = await createGraphqlSustainedCollector(graphqlH2PrivateValues(authority.fixture));
    for (const mode of graphqlH2Modes) {
      const directory = resolve(output, mode.toLowerCase());
      await mkdir(directory, { mode: 0o700 });
      await collector.begin(directory);
      const observed = await runSupervisedWorker(
        new URL('./graphql-h2-worker.mjs', import.meta.url),
        {
          ...plan,
          mode,
          fixture: authority.fixture,
          directory,
          collector: collector.endpoint,
          rawPath: resolve(directory, 'latency.jsonl'),
        },
        {
          profile: plan.kind === 'measure' ? 'sustained' : 'standard',
          timeoutMs: plan.kind === 'measure' ? 300000 : 60000,
          sampleIntervalMs: 50,
        },
      );
      const exports = await collector.end(),
        checkpoint = {
          ...graphqlH2ArtifactMetadata(
            { ...metadata, mode },
            observed.message?.report ?? { mode },
            { file: 'observations.json', scope: 'complete profile checkpoint' },
          ),
          mode,
          samplingRatio: mode === 'STANDARD' ? 0.1 : mode === 'DETAILED' ? 1 : null,
          validation: 'UNVERIFIED',
          releaseGate: false,
          observed,
          collector: exports,
          sampleCount: observed.message?.report?.measurement?.completed ?? 0,
          runIterationCount: 1,
        };
      await writeFile(
        resolve(directory, 'observations.json'),
        JSON.stringify(checkpoint, null, 2) + '\n',
        { flag: 'wx', mode: 0o600 },
      );
      const partial = observed.message?.report ?? { mode };
      const artifacts = [];
      for (const [file, scope, maximumBytes] of [
        ['latency.jsonl', 'steady logical operations', plan.maxRawBytes],
        ['wire.jsonl', 'steady native wire exchange components', plan.maxRawBytes],
        ['otlp.jsonl', 'stock SDK exports including verification/warmup/steady/flush', 67108864],
      ]) {
        try {
          artifacts.push({
            ...(await captureGraphqlH2Artifact(directory, file, maximumBytes)),
            scope,
          });
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
      }
      let usage = partial.instrumentation?.usage;
      if (!usage) {
        try {
          await lstat(resolve(directory, 'usage.jsonl'));
          usage = await captureGraphqlH2Usage(directory, graphqlH2PrivateValues(authority.fixture));
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
      }
      for (const member of usage?.members ?? []) {
        const actual = await captureGraphqlH2Artifact(directory, member.file, 11141120);
        assert.equal(actual.bytes, member.bytes);
        assert.equal(actual.sha256, member.sha256);
        artifacts.push({ ...member, scope: 'stock usage across verification/warmup/steady/flush' });
      }
      for (const artifact of artifacts)
        await saveGraphqlH2ArtifactMetadata(directory, { ...metadata, mode }, partial, artifact);
      assert.equal(
        observed.message?.ok,
        true,
        'GraphQL H2 profile failed; retain its private UNVERIFIED checkpoint',
      );
      assert.equal(exports.failures, 0);
      assert.equal(observed.resource.allChildrenWaited, true);
      assert.equal(observed.resource.remainingOwnedProcesses, 0);
      assert.equal(observed.resource.rssReadQuality.inaccessibleReads, 0);
      assert.equal(observed.resource.rssReadQuality.allObservedReadsAccessible, true);
      assert.equal(observed.resource.descendantDiscoveryQuality.inaccessibleReads, 0);
      assert.equal(observed.resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
      const report = observed.message.report;
      if (plan.kind === 'verify') assert.equal(report.resource, null);
      else {
        const logical = new Map();
        const raw = await captureFile(
          resolve(directory, 'latency.jsonl'),
          plan.maxRawBytes,
          'Unsafe GraphQL H2 raw observations',
        );
        try {
          assert.equal(raw.bytes.length, report.rawArtifact.bytes);
          assert.equal(
            createHash('sha256').update(raw.bytes).digest('hex'),
            report.rawArtifact.sha256,
          );
          const rows = raw.bytes
            .toString('utf8')
            .trim()
            .split('\n')
            .filter(Boolean)
            .map(JSON.parse);
          assert.equal(rows.length, report.rawArtifact.count);
          assert.equal(rows.length, report.measurement.completed);
          for (const row of rows) {
            assert.deepEqual(Object.keys(row).sort(), [
              'elapsedMs',
              'error',
              'index',
              'tenantIndex',
            ]);
            assert.ok(Number.isFinite(row.elapsedMs) && row.elapsedMs >= 0);
            assert.equal(row.error, null);
            assert.ok([0, 1].includes(row.tenantIndex));
            assert.ok(Number.isSafeInteger(row.index) && row.index >= 0 && !logical.has(row.index));
            logical.set(row.index, row.tenantIndex);
          }
        } finally {
          raw.bytes.fill(0);
        }
        const wire = await captureFile(
          resolve(directory, 'wire.jsonl'),
          plan.maxRawBytes,
          'Unsafe GraphQL H2 wire observations',
        );
        try {
          assert.equal(wire.bytes.length, report.wireArtifact.bytes);
          assert.equal(
            createHash('sha256').update(wire.bytes).digest('hex'),
            report.wireArtifact.sha256,
          );
          const records = wire.bytes
            .toString('utf8')
            .trim()
            .split('\n')
            .filter(Boolean)
            .map(JSON.parse);
          assert.equal(records.length, report.wireArtifact.records);
          assert.equal(records.length, report.measurement.completed);
          assert.equal(new Set(records.map((record) => record.index)).size, records.length);
          for (const record of records) {
            assert.deepEqual(Object.keys(record).sort(), [
              'alpn',
              'authorized',
              'cipher',
              'connectAndTlsMs',
              'httpVersion',
              'index',
              'postHandshakeMs',
              'requestClosed',
              'resumed',
              'sessionClosed',
              'socketClosed',
              'status',
              'tenantIndex',
              'tlsProtocol',
              'totalWireMs',
            ]);
            for (const key of ['connectAndTlsMs', 'postHandshakeMs', 'totalWireMs'])
              assert.ok(Number.isFinite(record[key]) && record[key] >= 0);
            assert.ok(
              Math.abs(record.totalWireMs - record.connectAndTlsMs - record.postHandshakeMs) <
                0.000001,
            );
            assert.equal(record.authorized, true);
            assert.equal(record.resumed, false);
            assert.equal(record.status, 200);
            assert.equal(record.tlsProtocol, 'TLSv1.3');
            assert.equal(record.alpn, plan.transport === 'http2' ? 'h2' : 'http/1.1');
            assert.equal(record.httpVersion, plan.transport === 'http2' ? '2.0' : '1.1');
            assert.equal(record.requestClosed, true);
            assert.equal(record.socketClosed, true);
            assert.equal(record.sessionClosed, plan.transport === 'http2' ? true : null);
            assert.ok(
              Number.isSafeInteger(record.index) &&
                record.index >= 0 &&
                [0, 1].includes(record.tenantIndex),
            );
            assert.ok(
              typeof record.cipher === 'string' &&
                record.cipher.length > 0 &&
                record.cipher.length <= 128,
            );
            assert.equal(logical.get(record.index), record.tenantIndex);
          }
        } finally {
          wire.bytes.fill(0);
        }
      }
      if (['STANDARD', 'DETAILED'].includes(mode)) {
        assert.ok(exports.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
        if (mode === 'DETAILED') assert.ok(exports.spans > 0);
      } else assert.equal(exports.receivedBodies, 0);
      profiles.push({ ...checkpoint, validation: 'VERIFIED_FUNCTIONAL' });
    }
    assert.deepEqual(await hashes(), sourceFilesSha256);
    await writeFile(
      resolve(output, 'report.json'),
      JSON.stringify(
        {
          ...graphqlH2ArtifactMetadata(
            metadata,
            { mode: 'MULTI_PROFILE', timed: profiles.some((profile) => profile.timed) },
            {
              file: 'report.json',
              scope:
                'Index of separate profile observations; aggregate latency and resource estimates are unsupported',
            },
          ),
          classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
          measured: plan.kind === 'measure',
          timed: profiles.some((profile) => profile.timed),
          releaseGate: false,
          repetitions: 1,
          sufficientlyRepeated: false,
          profiles,
          sampleCount: profiles.reduce((sum, row) => sum + row.sampleCount, 0),
          resourceScope:
            'Worker includes fresh-TLS client and server, request/stream/session/socket retirement and raw recording before the GC window freezes. Parent issuer/collector, supervision and other services are excluded; final raw flush/hash and SDK export are outside the traffic window. Wire records separate client connect+TLS time from post-handshake HTTP/framing/auth/GraphQL/client parsing/retirement time; neither component is a framework-only or CPU measurement.',
          baselineScope:
            'Every child imports the shared workload/framework modules. BASELINE executes stock Fastify/Mercurius/jose, not a bare upstream-only memory footprint or full framework provenance/weighted-complexity/lifecycle/audit equivalence.',
          acceptance:
            'No calibrated TLS/framework incremental overhead, multiplexing capacity, repetition/soak, WSS or shared-NATS acceptance. HTTP2 and forced HTTP1 fallback must be run separately at identical declared load for descriptive comparisons only.',
        },
        null,
        2,
      ) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
    return {
      profiles: profiles.length,
      classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      measured: plan.kind === 'measure',
      timed: profiles.some((profile) => profile.timed),
      releaseGate: false,
    };
  } finally {
    try {
      await collector?.close();
    } finally {
      await authority?.close();
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    console.log(JSON.stringify(await runGraphqlH2(process.argv.slice(2))));
  } catch {
    console.error('GraphQL H2 comparison failed; retain private UNVERIFIED observations');
    process.exitCode = 1;
  }
}
