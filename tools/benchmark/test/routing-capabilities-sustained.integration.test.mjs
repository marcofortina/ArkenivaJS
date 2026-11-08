// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, readFile, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { runCapabilityComparison } from '../routing-capabilities-sustained.mjs';
import { capabilityPlan } from '../routing-capabilities-sustained-policy.mjs';
import { startRoutingSustainedFixture } from '../routing-sustained-fixture.mjs';
import { runCapabilitiesWorker } from '../routing-capabilities-sustained-worker.mjs';

for (const visible of [0, 10, 100, 1000])
  test(
    `Four SDK profiles preserve exactly ${visible} capabilities and real authenticated HTTP parents`,
    { timeout: 120000 },
    async (t) => {
      const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-capability-verify-'));
      let accepted = false;
      try {
        const report = await runCapabilityComparison([
          '--verify',
          '--output',
          join(parent, 'report'),
          '--visible',
          String(visible),
        ]);
        assert.equal(report.accepted, true);
        assert.equal(report.measured, false);
        assert.equal(report.timed, false);
        assert.equal(report.profiles.length, 4);
        for (const profile of report.profiles) {
          assert.equal(profile.result.registry.visible, visible);
          assert.equal(profile.result.http.finished, 9);
          assert.equal(profile.result.overflowHttp.finished, 1);
          assert.equal(profile.result.providerLoads, profile.mode === 'BASELINE' ? 0 : 1);
          assert.equal(profile.result.http.active + profile.result.http.physicalSockets, 0);
          assert.ok(Object.values(profile.result.businessEffects).every((value) => value === 0));
          if (['STANDARD', 'DETAILED'].includes(profile.mode)) {
            assert.equal(profile.result.usage.httpParents, 6);
            assert.equal(profile.result.overflowUsage.httpParents, 1);
            assert.equal(profile.result.usage.routingChildren, 0);
            assert.equal(profile.actualSdkHttpCount, 10);
          }
        }
        accepted = true;
      } finally {
        if (accepted) await rm(parent, { recursive: true, force: true });
        else t.diagnostic('Failed owned capability verification retained at ' + parent);
      }
    },
  );

test(
  'Fixed smoke offers retain complete raw windows, SDK counts and parent-only byte ownership',
  { timeout: 120000 },
  async (t) => {
    const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-capability-smoke-'));
    let accepted = false;
    const previous = process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE;
    process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE = '1';
    try {
      const report = await runCapabilityComparison([
        '--smoke',
        '--output',
        join(parent, 'report'),
        '--visible',
        '10',
        '--rate',
        '2',
        '--concurrency',
        '1',
      ]);
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.sampleCount, 16);
      for (const profile of report.profiles) {
        assert.equal(profile.result.warmup.sampleCount, 2);
        assert.equal(profile.result.steady.sampleCount, 4);
        for (const phase of ['warmup', 'steady']) {
          const rows = (
            await readFile(join(parent, 'report', profile.mode, phase, 'latency.jsonl'), 'utf8')
          )
            .trim()
            .split('\n')
            .map(JSON.parse);
          assert.equal(
            rows.filter((row) => row.recordType === 'sample').length,
            phase === 'warmup' ? 2 : 4,
          );
          assert.ok(
            rows
              .filter((row) => row.recordType === 'sample')
              .every((row) => row.status === 'ok' && row.tenantIndex === 0),
          );
          assert.equal(profile.result[phase].resource.gcDelivery.observerDisconnected, true);
        }
        assert.equal(profile.result.http.finished, 15);
        if (['STANDARD', 'DETAILED'].includes(profile.mode)) {
          assert.equal(profile.result.usage.httpParents, 12);
          assert.equal(profile.result.overflowUsage.httpParents, 1);
          assert.equal(profile.actualSdkHttpCount, 16);
        }
      }
      accepted = true;
    } finally {
      if (previous === undefined) delete process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE;
      else process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE = previous;
      if (accepted) await rm(parent, { recursive: true, force: true });
      else t.diagnostic('Failed owned capability smoke retained at ' + parent);
    }
  },
);

test(
  'A real SDK export rejection retains earlier completed phase checkpoints and closes both listeners',
  { timeout: 60000 },
  async (t) => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-capability-export-red-')),
      collector = createServer((request, response) => {
        request.resume();
        response.writeHead(500).end('{}');
      });
    const errors = [];
    let rejectedExports = 0;
    collector.on('request', () => rejectedExports++);
    let authority,
      accepted = false;
    try {
      await new Promise((resolve) => collector.listen(0, '127.0.0.1', resolve));
      authority = await startRoutingSustainedFixture();
      const plan = capabilityPlan(['--smoke', '--output', directory, '--visible', '10']),
        result = await runCapabilitiesWorker({
          fixture: authority.fixture,
          plan,
          directory,
          mode: 'STANDARD',
          endpoint: 'http://127.0.0.1:' + collector.address().port,
          metadata: {
            mode: 'STANDARD',
            planKind: 'smoke',
            nodeVersion: process.version,
            sourceFilesSha256: {},
          },
        });
      assert.equal(result.accepted, false);
      assert.equal(result.failure.stage, 'exports');
      assert.ok(rejectedExports > 0, 'The real SDK must have reached the rejecting collector');
      assert.equal(result.warmup.sampleCount, 2);
      assert.equal(result.steady.sampleCount, 4);
      for (const [phase, count] of [
        ['warmup', 2],
        ['steady', 4],
      ]) {
        const rows = (await readFile(join(directory, phase, 'latency.jsonl'), 'utf8'))
          .trim()
          .split('\n')
          .map(JSON.parse);
        assert.equal(
          rows.filter((row) => row.recordType === 'sample' && row.status === 'ok').length,
          count,
        );
        assert.equal(result[phase].resource.gcDelivery.observerDisconnected, true);
      }
      assert.equal(
        result.http.active +
          result.http.physicalSockets +
          result.overflowHttp.active +
          result.overflowHttp.physicalSockets,
        0,
      );
      await access(join(directory, 'warmup.json'));
      await access(join(directory, 'steady.json'));
      accepted = true;
    } finally {
      try {
        await authority?.close();
      } catch (error) {
        errors.push(error);
      }
      collector.closeAllConnections();
      await new Promise((resolve) => collector.close(resolve));
      if (accepted) await rm(directory, { recursive: true, force: true });
      else t.diagnostic('Failed owned capability export-control retained at ' + directory);
    }
    if (errors.length) throw new AggregateError(errors);
  },
);
