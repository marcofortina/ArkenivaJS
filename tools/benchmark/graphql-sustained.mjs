// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdir, open, readFile, realpath, writeFile } from 'node:fs/promises';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cpus, arch, platform, release } from 'node:os';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runSupervisedWorker } from './supervised-resources.mjs';
import { runOrder } from './http-analysis.mjs';
import { createGraphqlSustainedFixture } from './graphql-sustained-fixture.mjs';
import {
  graphqlSustainedModes,
  graphqlSustainedPlan,
  graphqlSustainedUsagePolicy,
} from './graphql-sustained-policy.mjs';

const sourceNames = [
  'graphql-sustained.mjs',
  'fixture-admission.mjs',
  'graphql-sustained-fixture.mjs',
  'graphql-sustained-workload.mjs',
  'graphql-sustained-worker.mjs',
  'graphql-sustained-policy.mjs',
  'graphql-h2-evidence.mjs',
  'sql-query-workload.mjs',
  'http-issuer.mjs',
  'http-tls.mjs',
  'http-analysis.mjs',
  'sessions-workload.mjs',
  'gc-observer.mjs',
  'supervised-resources.mjs',
  'supervised-resources.py',
  'supervised-bridge.mjs',
];
const require = createRequire(import.meta.url);

/** Real OTLP JSON exports are retained privately after bounded privacy/label checks. */
export async function createGraphqlSustainedCollector(privateValues, maximumBytes = 33554432) {
  assert.ok(
    Number.isSafeInteger(maximumBytes) && maximumBytes >= 1048576 && maximumBytes <= 134217728,
    'Select a finite GraphQL export byte capacity from 1 to 128 MiB',
  );
  let active;
  const tasks = new Set();
  const server = createServer({ maxHeaderSize: 4096 }, (request, response) => {
    const task = (async () => {
      assert.ok(active);
      assert.equal(request.method, 'POST');
      assert.ok(['/v1/traces', '/v1/metrics'].includes(request.url));
      let bytes = 0;
      const chunks = [];
      for await (const chunk of request) {
        bytes += chunk.length;
        assert.ok(bytes <= 1048576);
        chunks.push(chunk);
      }
      assert.ok(
        active.bytes + bytes <= maximumBytes,
        'The owned GraphQL collector capacity is exhausted',
      );
      const encoded = Buffer.concat(chunks).toString('utf8');
      for (const value of privateValues)
        assert.equal(encoded.includes(value), false, 'Private GraphQL input reached OTLP');
      const body = JSON.parse(encoded);
      if (request.url === '/v1/metrics') {
        for (const resource of body.resourceMetrics ?? [])
          for (const scope of resource.scopeMetrics ?? [])
            for (const metric of scope.metrics ?? []) {
              assert.equal(typeof metric.name, 'string');
              active.metrics.add(metric.name);
              for (const point of (metric.sum ?? metric.histogram ?? metric.gauge)?.dataPoints ??
                [])
                for (const attribute of point.attributes ?? [])
                  assert.doesNotMatch(
                    attribute.key,
                    /tenant|request[._]?id|query[._]?text|variable|sql\.statement/i,
                  );
            }
      } else
        for (const resource of body.resourceSpans ?? [])
          for (const scope of resource.scopeSpans ?? []) active.spans += (scope.spans ?? []).length;
      const line = Buffer.from(JSON.stringify(body) + '\n');
      // The controller serializes file appends even when exporter batches overlap.
      active.bytes += bytes;
      active.received++;
      const capture = active;
      capture.queue = capture.queue.then(async () => {
        let offset = 0;
        while (offset < line.length) {
          const result = await capture.handle.write(line, offset, line.length - offset);
          assert.ok(result.bytesWritten > 0);
          offset += result.bytesWritten;
        }
      });
      await capture.queue;
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('{}');
    })()
      .catch(() => {
        if (active) active.failures++;
        if (!response.headersSent) response.writeHead(400, { 'content-type': 'application/json' });
        response.end('{}');
      })
      .finally(() => tasks.delete(task));
    tasks.add(task);
  });
  server.requestTimeout = 5000;
  server.headersTimeout = 5000;
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  return {
    endpoint: 'http://127.0.0.1:' + server.address().port,
    async begin(directory) {
      assert.equal(active, undefined);
      active = {
        handle: await open(resolve(directory, 'otlp.jsonl'), 'wx', 0o600),
        queue: Promise.resolve(),
        received: 0,
        bytes: 0,
        failures: 0,
        metrics: new Set(),
        spans: 0,
      };
    },
    async end() {
      await Promise.all([...tasks]);
      const capture = active;
      assert.ok(capture);
      active = undefined;
      try {
        await capture.queue;
        return {
          receivedBodies: capture.received,
          receivedBytes: capture.bytes,
          maximumAcceptedExportBytes: maximumBytes,
          failures: capture.failures,
          spans: capture.spans,
          metricNames: [...capture.metrics].sort(),
        };
      } finally {
        await capture.handle.close();
      }
    },
    async close() {
      server.closeAllConnections();
      await new Promise((done) => server.close(done));
      await Promise.all([...tasks]);
      if (active) {
        const capture = active;
        active = undefined;
        try {
          await capture.queue;
        } finally {
          await capture.handle.close();
        }
      }
    },
  };
}

async function sourceHashes() {
  const hashes = {};
  for (const name of sourceNames) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe GraphQL benchmark source',
    );
    try {
      hashes['tools/benchmark/' + name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return hashes;
}

async function verifyRaw(path, expected, maximumBytes) {
  const source = await captureFile(path, maximumBytes, 'Unsafe GraphQL raw artifact');
  try {
    assert.equal(source.bytes.length, expected.bytes);
    assert.equal(createHash('sha256').update(source.bytes).digest('hex'), expected.sha256);
    const lines = source.bytes.toString('utf8').trim().split('\n').filter(Boolean);
    assert.equal(lines.length, expected.count);
    for (const line of lines) {
      const record = JSON.parse(line);
      assert.deepEqual(Object.keys(record).sort(), ['elapsedMs', 'error', 'index', 'tenantIndex']);
      assert.ok(Number.isFinite(record.elapsedMs) && record.elapsedMs >= 0);
      assert.equal(record.error, null);
      assert.ok([0, 1].includes(record.tenantIndex));
    }
  } finally {
    source.bytes.fill(0);
  }
}

/** One selected workload, fixed declared load, four isolated profile processes. */
export async function runGraphqlSustained(args) {
  const plan = graphqlSustainedPlan(args),
    workspace = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    parent = await realpath(dirname(plan.output)),
    output = resolve(parent, basename(plan.output));
  assert.ok(
    output !== workspace && !output.startsWith(workspace + sep),
    'GraphQL evidence must remain outside the product repository',
  );
  await mkdir(output, { mode: 0o700 });
  const gitSha = execFileSync('/usr/bin/git', ['rev-parse', 'HEAD'], {
      cwd: workspace,
      encoding: 'utf8',
    }).trim(),
    workingTreeDirty =
      execFileSync('/usr/bin/git', ['status', '--porcelain'], {
        cwd: workspace,
        encoding: 'utf8',
      }).trim().length > 0,
    sourceFilesSha256 = await sourceHashes(),
    startedAt = new Date().toISOString(),
    hardware = {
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
    };
  let authority, collector;
  const profiles = [];
  try {
    authority = await createGraphqlSustainedFixture();
    collector = await createGraphqlSustainedCollector(
      [
        ...authority.fixture.tokens,
        authority.fixture.readOnlyToken,
        authority.fixture.invalidToken,
        authority.fixture.databaseUrl,
        'private-order-',
        'owned-private-note',
      ],
      plan.maxExportBytes,
    );
    for (const { mode } of runOrder(1, 137)) {
      assert.ok(graphqlSustainedModes.includes(mode));
      const directory = resolve(output, mode.toLowerCase());
      await mkdir(directory, { mode: 0o700 });
      const before = await authority.observe();
      await collector.begin(directory);
      const observed = await runSupervisedWorker(
        new URL('./graphql-sustained-worker.mjs', import.meta.url),
        {
          ...plan,
          mode,
          directory,
          fixture: authority.fixture,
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
        after = await authority.observe();
      const checkpoint = {
        validation: 'UNVERIFIED',
        classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: plan.kind === 'measure',
        timed: observed.message?.report?.timed ?? false,
        releaseGate: false,
        scenarioId: 'graphql-' + plan.scenario,
        gitSha,
        workingTreeDirty,
        sourceFilesSha256,
        mode,
        nodeVersion: process.version,
        startedAt,
        hardware,
        loadProfile: {
          kind: plan.load,
          protocol: plan.protocol,
          offeredOpsPerSecond: plan.rate,
          concurrency: plan.concurrency,
          warmupSeconds: plan.warmupSeconds,
          steadySeconds: plan.measuredSeconds,
          maximumObservationsPerWindow: plan.maxObservations,
          maximumRawArtifactBytes: plan.maxRawBytes,
          maximumAcceptedExportBytes: plan.maxExportBytes,
          usageCapture: ['STANDARD', 'DETAILED'].includes(mode)
            ? graphqlSustainedUsagePolicy
            : null,
        },
        sampleCount: observed.message?.report?.measurement?.completed ?? 0,
        runIterationCount: 1,
        environmentVersions: {
          node: process.version,
          openssl: process.versions.openssl,
          postgres: authority.fixture.postgresVersion,
          fastify: require('fastify/package.json').version,
          '@fastify/rate-limit': require('@fastify/rate-limit/package.json').version,
          mercurius: require('mercurius/package.json').version,
          graphql: require('graphql/package.json').version,
          pg: require('pg/package.json').version,
        },
        observed,
        collector: exports,
        durableReceiptDelta: after.receipts - before.receipts,
        coverage: {
          actualWire: true,
          realPostgres: true,
          exactTenantCpu: false,
          resourceScope:
            'Worker process includes both HTTPS client and server; supervisor additionally covers its lifecycle. Parent issuer/collector and PostgreSQL resources are excluded.',
          baselinePolicy:
            'Direct Mercurius has actual JWT/scope/tenant/field guards and stock depth validation; complete framework weighted complexity, result and lifecycle guards are not policy-equivalent. No relative overhead release verdict.',
          deferred: [
            '100/500/1000-concurrency sustained acceptance',
            'WSS and shared-NATS measurement',
            'H2/fallback',
            'complete complexity/failure-load matrix',
            'five independent repeats',
            'one-hour soak',
          ],
        },
      };
      await writeFile(
        resolve(directory, 'observations.json'),
        JSON.stringify(checkpoint, null, 2) + '\n',
        { flag: 'wx', mode: 0o600 },
      );
      assert.equal(
        observed.message?.ok,
        true,
        'The GraphQL worker failed; retain its private UNVERIFIED checkpoint',
      );
      assert.equal(exports.failures, 0);
      const report = observed.message.report;
      assert.equal(after.receipts - before.receipts, report.expectedNewReceipts);
      if (plan.measuredSeconds > 0) {
        assert.equal(report.rawArtifact.count, report.measurement.completed);
        await verifyRaw(resolve(directory, 'latency.jsonl'), report.rawArtifact, plan.maxRawBytes);
      } else assert.equal(report.resource, null);
      if (['STANDARD', 'DETAILED'].includes(mode)) {
        assert.ok(exports.metricNames.some((name) => name.startsWith('arkenivajs.graphql.')));
        assert.ok(report.instrumentation.technical.graphqlChildren > 0);
        if (mode === 'DETAILED') assert.ok(exports.spans > 0);
      } else assert.equal(exports.receivedBodies, 0);
      profiles.push({ ...checkpoint, validation: 'VERIFIED_FUNCTIONAL', releaseGate: false });
    }
    await writeFile(
      resolve(output, 'report.json'),
      JSON.stringify(
        {
          scenarioId: 'graphql-' + plan.scenario,
          gitSha,
          workingTreeDirty,
          sourceFilesSha256,
          startedAt,
          nodeVersion: process.version,
          classification: plan.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
          measured: plan.kind === 'measure',
          timed: profiles.some((profile) => profile.timed),
          releaseGate: false,
          kind: plan.kind,
          calibration:
            'Not established; declared open offered rate or closed client count only, no sustained-capacity or relative-overhead acceptance',
          profiles,
        },
        null,
        2,
      ) + '\n',
      { flag: 'wx', mode: 0o600 },
    );
    return {
      profiles: profiles.length,
      scenario: plan.scenario,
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
    console.log(JSON.stringify(await runGraphqlSustained(process.argv.slice(2))));
  } catch {
    console.error('GraphQL sustained comparison failed; retain private UNVERIFIED observations');
    process.exitCode = 1;
  }
}
