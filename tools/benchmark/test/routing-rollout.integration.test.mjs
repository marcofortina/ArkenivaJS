// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

test(
  'Independent signed HTTPS pods preserve mixed revisions, data-only restart and physical drain',
  { timeout: 120000 },
  async (t) => {
    const parent = await mkdtemp(join(tmpdir(), 'arkenivajs-rollout-')),
      output = join(parent, 'observations');
    let accepted = false;
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../routing-rollout.mjs', import.meta.url)),
          '--verify',
          '--output',
          output,
        ],
        {
          timeout: 110000,
          maxBuffer: 65536,
          env: { ...process.env, ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE: '1' },
        },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.verified, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.controls.staleSnapshotRejectedAgainstOperatorR2, true);
      assert.equal(report.distinctChildPids, 5);
      assert.equal(report.allChildrenRetired, true);
      assert.equal(report.pods.length, 5);
      assert.deepEqual(
        report.pods
          .map((pod) => [pod.slot, pod.revision, pod.activationGeneration, pod.contentChecksum])
          .sort((left, right) => left[0] - right[0]),
        report.registryFacts.flatMap((facts, index) =>
          (index === 0 ? [0, 1] : index === 1 ? [2, 3] : [4]).map((slot) => [
            slot,
            facts.revision,
            facts.activationGeneration,
            facts.contentChecksum,
          ]),
        ),
      );
      assert.equal(report.supervisorResource.remainingOwnedProcesses, 0);
      assert.deepEqual(
        report.registryFacts.map((row) => [row.revision, row.activationGeneration]),
        [
          ['rollout-r1', 1],
          ['rollout-r2', 2],
          ['rollout-r3', 3],
        ],
      );
      assert.equal(new Set(report.registryFacts.map((row) => row.bootstrapCatalogSha256)).size, 1);
      assert.ok(report.milestones.includes('mixed-r1-r2'));
      assert.ok(report.milestones.includes('mixed-r2-r3-no-fallback'));
      const rows = (await readFile(join(output, 'requests.jsonl'), 'utf8'))
        .trim()
        .split('\n')
        .map(JSON.parse);
      assert.equal(rows.length, report.requests);
      assert.ok(rows.every((row) => row.tlsAuthorized && row.physicalClosed));
      assert.ok(
        rows.some(
          (row) =>
            row.revision === 'rollout-r1' &&
            row.actorSlot === 2 &&
            row.kind === 'dispatch' &&
            row.status === 404,
        ),
      );
      assert.ok(
        rows.some(
          (row) =>
            row.revision === 'rollout-r2' &&
            row.actorSlot === 2 &&
            row.kind === 'dispatch' &&
            row.status === 200,
        ),
      );
      assert.ok(
        rows.some(
          (row) => row.revision === 'rollout-r2' && row.actorSlot === 1 && row.version === 2,
        ),
      );
      assert.ok(
        rows.some(
          (row) =>
            row.revision === 'rollout-r3' &&
            row.actorSlot === 1 &&
            row.kind === 'dispatch' &&
            row.status === 404,
        ),
      );
      assert.ok(
        report.pods.every(
          (pod) =>
            pod.state === 'CLOSED' &&
            !pod.listening &&
            pod.physicalSockets === 0 &&
            pod.activeHandlers === 0 &&
            pod.providerLoads === 1 &&
            pod.resource.gcDelivery.observerDisconnected,
        ),
      );
      for (const name of (await readdir(output)).filter(
        (name) => !name.endsWith('.metadata.json'),
      )) {
        const bytes = await readFile(join(output, name)),
          sidecar = JSON.parse(await readFile(join(output, name + '.metadata.json'), 'utf8'));
        assert.equal(sidecar.artifactSha256, createHash('sha256').update(bytes).digest('hex'));
        assert.equal(sidecar.artifactBytes, bytes.length);
        assert.equal(sidecar.releaseGate, false);
        assert.equal(sidecar.measured, false);
        if (/^pod-[0-4]-stopped\.json$/.test(name))
          assert.equal(JSON.parse(bytes.toString('utf8')).timed, sidecar.timed);
        assert.equal(
          sidecar.timed,
          ['requests.jsonl', 'report.json', 'case-observations.json'].includes(name) ||
            /^pod-[0-4]-stopped\.json$/.test(name),
        );
        assert.equal(
          sidecar.sampleCount,
          ['requests.jsonl', 'report.json', 'case-observations.json'].includes(name)
            ? rows.length
            : 1,
        );
        assert.equal(typeof sidecar.sampleCountScope, 'string');
        assert.deepEqual(sidecar.sourceFilesSha256, report.sourceFilesSha256);
      }
      t.diagnostic(
        JSON.stringify({
          requests: rows.length,
          independentProcesses: 5,
          classification: 'finite functional probe only',
        }),
      );
      accepted = true;
    } finally {
      if (accepted) await rm(parent, { recursive: true, force: true });
      else t.diagnostic('Failed owned rollout evidence retained at ' + parent);
    }
  },
);
