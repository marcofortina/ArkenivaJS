// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, readdir, stat, rm } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { runPureComparison } from '../pure-comparison.mjs';
import { runOrder } from '../http-analysis.mjs';
import { socketEchoCounts, measureSocketEcho } from '../socket-sustained.mjs';
import {
  nativeSocket,
  prepareSocketEcho,
  socketEchoWorkload,
  completeSocketEcho,
} from '../socket-workload.mjs';

async function retainedProfiles(output, modes) {
  const collectorName = 'collector-rejection-observations.json',
    profileNames = modes.map((mode) => mode.toLowerCase() + '-observations.json');
  assert.deepEqual((await readdir(output)).sort(), [collectorName, ...profileNames].sort());
  const checkpoints = new Map();
  for (const name of [collectorName, ...profileNames]) {
    const path = join(output, name),
      encoded = await readFile(path, 'utf8'),
      checkpoint = JSON.parse(encoded);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    assert.equal(encoded.includes('owned-private-socket-input'), false);
    assert.equal(checkpoint.validation, 'UNVERIFIED');
    assert.equal(checkpoint.releaseGate, false);
    checkpoints.set(name, checkpoint);
  }
  // Collector rejection evidence is separate from completed worker checkpoints.
  const collector = checkpoints.get(collectorName).collector;
  for (const name of ['receivedBodies', 'totalBytes', 'rejectedExports'])
    assert.equal(collector[name], 0);
  assert.ok(Object.values(collector.rejectionStages).every((count) => count === 0));
  return profileNames.map((name) => checkpoints.get(name));
}

for (const [transport, bytes] of [
  ['tcp64', 64],
  ['tcp64k', 65536],
  ['tls', 64],
  ['udp', 256],
  ['unix', 4096],
])
  test(
    `Fixed socket windows reconcile ${transport} counters and retire every independent client`,
    {
      timeout: 45000,
      skip: process.env.ARKENIVA_SOCKET_SUSTAINED_DISPOSABLE !== '1',
    },
    async () => {
      const requested = process.env.ARKENIVA_SOCKET_WINDOW_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'arkenivajs-socket-window-test-'))
            : undefined,
        directory = requested === undefined ? temporary : join(requested, transport);
      if (requested !== undefined) {
        assert.ok(
          typeof requested === 'string' && requested.length > 0 && resolve(requested) === requested,
        );
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(requested !== root && !requested.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      try {
        const output = join(directory, 'out');
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../socket.mjs', import.meta.url)),
            '--window-smoke-' + transport,
            output,
          ],
          {
            timeout: 40000,
            maxBuffer: 1048576,
            env: {
              ...process.env,
              ARKENIVA_SOCKET_BENCHMARK_DISPOSABLE: '1',
            },
          },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(
          report.scenarioId,
          'socket-window-' + transport + '-independent-client-lifecycle',
        );
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.resourceProfile, 'sustained');
        assert.equal(report.profileTimeoutMs, 280000);
        assert.equal(report.records.length, 4);
        const checkpoints = (await readdir(output)).filter((name) =>
          name.endsWith('-observations.json'),
        );
        assert.equal(checkpoints.length, 4);
        for (const name of checkpoints) {
          const checkpoint = JSON.parse(await readFile(join(output, name), 'utf8'));
          assert.equal(checkpoint.validation, 'UNVERIFIED');
          assert.equal(checkpoint.releaseGate, false);
          assert.equal(checkpoint.accepted, true);
          checkCoordinatorResource(checkpoint.coordinatorResource);
          assert.equal(checkpoint.processTreeResource.remainingOwnedProcesses, 0);
          assert.equal(checkpoint.records[0].sampleCount, 4);
        }
        assert.equal(report.collector.inputOccurrences, 0);
        assert.doesNotMatch(
          encoded,
          /arkenivajs-socket-comparison-|127\.0\.0\.1|localhost|tenantIndex/,
        );
        for (const row of report.records) {
          checkCoordinatorResource(row.coordinatorResource);
          assert.equal(row.accepted, true);
          assert.equal(row.processTreeResource.allChildrenWaited, true);
          assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
          assert.equal(row.completion.checkedEchoes, 6);
          assert.equal(row.completion.sampledEchoes, 4);
          assert.equal(row.completion.warmupEchoes, 2);
          assert.equal(row.completion.independentClientProcessesWaited, 6);
          assert.equal(row.completion.listenerClosed, true);
          assert.equal(row.completion.receivedApplicationBytes, 6 * bytes);
          assert.equal(row.completion.sentApplicationBytes, 6 * bytes);
          assert.equal(row.completion.acceptedConnections, transport === 'udp' ? 0 : 6);
          const record = row.records[0];
          assert.equal(record.accepted, true);
          assert.equal(record.sampleCount, 4);
          assert.equal(record.rawLatency.values.length, 4);
          assert.equal(record.warmupIterations, 2);
          for (const [name, count, milliseconds] of [
            ['warmup', 2, 1000],
            ['measured', 4, 2000],
          ]) {
            const phase = record.loadWindows[name];
            assert.equal(phase.offered, count);
            assert.equal(phase.completed, count);
            assert.equal(phase.samples.length, count);
            assert.ok(phase.elapsedMs >= milliseconds);
            for (const key of ['errors', 'saturationDrops', 'schedulingDrops', 'pending'])
              assert.equal(phase[key], 0);
          }
          if (row.quality)
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(row.quality[key], 0);
          if (transport === 'tls') assert.equal(row.completion.completedAuthorizedTlsHandshakes, 6);
          if (transport === 'udp') {
            assert.equal(row.completion.handlerDurationMs.warmup.length, 2);
            assert.equal(row.completion.handlerDurationMs.measured.length, 4);
          }
          if (transport === 'unix') assert.equal(row.completion.unixPathRemoved, true);
        }
      } finally {
        if (temporary) await rm(directory, { recursive: true, force: true });
      }
    },
  );

test(
  'Corrupt native UDP echoes retain failed warmup outcomes and close the actual listener',
  { timeout: 10000 },
  async () => {
    const native = nativeSocket(),
      corrupt = {
        createUdpServer(options) {
          return native.createUdpServer(options, async (datagram, server) => {
            await server.reply(datagram, Buffer.alloc(datagram.bytes.length));
          });
        },
      },
      fixture = {
        marker: 'owned-corrupt-window',
        sampleUdpEcho: true,
        sustainedEcho: { kind: 'smoke', rate: 2 },
      };
    try {
      await prepareSocketEcho(corrupt, fixture);
      const [operation, work] = Object.entries(socketEchoWorkload(corrupt))[0];
      const record = { operation, ...(await measureSocketEcho(work, socketEchoCounts(fixture))) };
      assert.equal(record.accepted, false);
      assert.equal(record.loadWindows.warmup.errors, 2);
      assert.equal(record.loadWindows.measured, null);
      const completion = await completeSocketEcho(corrupt, { measure: true, records: [record] });
      assert.equal(completion.accepted, false);
      assert.equal(completion.listenerClosed, true);
      assert.equal(completion.acceptedConnections, 0);
      assert.equal(completion.receivedApplicationBytes, 512);
      assert.equal(completion.sentApplicationBytes, 512);
      assert.throws(() => socketEchoWorkload(corrupt));
    } finally {
      await native.close();
    }
  },
);

test(
  'Rejected physical worker results retain only private unverified observations',
  { timeout: 15000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-rejected-window-test-'));
    try {
      const output = join(directory, 'out');
      await assert.rejects(
        runPureComparison(
          {
            scenarioId: 'owned-rejected-window',
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: 30000,
            worker: new URL('./fixtures/pure-window-rejected-worker.mjs', import.meta.url),
            fixture: {},
            privacyValues: ['owned-private-socket-input'],
            privacyField: 'inputOccurrences',
          },
          ['--smoke', output],
        ),
        /unqualified load window/,
      );
      const [raw] = await retainedProfiles(output, [runOrder(1, 137)[0].mode]);
      assert.equal(raw.validation, 'UNVERIFIED');
      assert.equal(raw.accepted, false);
      assert.equal(raw.releaseGate, false);
      assert.equal(raw.completion.listenerClosed, true);
      assert.equal(raw.records[0].loadWindows.warmup.errors, 1);
      assert.equal(raw.records[0].loadWindows.measured, null);
      assert.equal(raw.processTreeResource.remainingOwnedProcesses, 0);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test(
  'A later synthetic profile failure preserves the earlier completed profile checkpoint',
  { timeout: 15000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-partial-window-test-'));
    try {
      const output = join(directory, 'out'),
        firstMode = runOrder(1, 137)[0].mode;
      await assert.rejects(
        runPureComparison(
          {
            scenarioId: 'synthetic-partial-window-control',
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: 30000,
            worker: new URL('./fixtures/pure-window-rejected-worker.mjs', import.meta.url),
            fixture: { acceptMode: firstMode },
            privacyValues: ['owned-private-socket-input'],
            privacyField: 'inputOccurrences',
          },
          ['--smoke', output],
        ),
        /unqualified load window/,
      );
      const checkpoints = await retainedProfiles(
        output,
        runOrder(1, 137)
          .slice(0, 2)
          .map(({ mode }) => mode),
      );
      assert.equal(checkpoints.find((row) => row.mode === firstMode).accepted, true);
      assert.equal(checkpoints.filter((row) => row.accepted === false).length, 1);
      for (const row of checkpoints) {
        assert.equal(row.validation, 'UNVERIFIED');
        assert.equal(row.releaseGate, false);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
