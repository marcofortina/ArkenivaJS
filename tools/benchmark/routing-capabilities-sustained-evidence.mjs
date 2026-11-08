// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { TextDecoder } from 'node:util';
import { createHash } from 'node:crypto';
import { captureFile } from '../../scripts/file-capture.mjs';
import { captureGraphqlH2Artifact } from './graphql-h2-evidence.mjs';
import { parseMeteringEvent } from '@arkenivajs/metering';
import {
  routingSustainedPrivateValues,
  assertRoutingPrivacy,
} from './routing-sustained-fixture.mjs';
import { capabilityMetadata } from './routing-capabilities-sustained-policy.mjs';

export async function capabilityArtifactData(directory, name, maximum) {
  const artifact = await captureGraphqlH2Artifact(directory, name, maximum);
  if (!artifact.bytes) return { ...artifact, data: Buffer.alloc(0) };
  const captured = await captureFile(
    join(directory, name),
    maximum,
    'Unsafe capability observation',
  );
  assert.ok(
    captured.info.nlink === 1n &&
      (captured.info.mode & 0o077n) === 0n &&
      (!process.getuid || captured.info.uid === BigInt(process.getuid())),
  );
  assert.equal(captured.bytes.length, artifact.bytes);
  assert.equal(createHash('sha256').update(captured.bytes).digest('hex'), artifact.sha256);
  return { ...artifact, data: captured.bytes };
}

/** Default five rotations remain unchanged; every authenticated discovery requires one real HTTP parent. */
export async function capabilityUsage(directory, fixture, quality, expected) {
  const names = (await readdir(directory)).filter(
      (name) => name.startsWith('usage.jsonl') && name !== 'usage.jsonl.lock',
    ),
    suffixes = names
      .filter((name) => name !== 'usage.jsonl')
      .map((name) => {
        assert.match(name, /^usage\.jsonl\.[1-5]$/);
        return Number(name.split('.').at(-1));
      })
      .sort((a, b) => a - b);
  assert.ok(names.includes('usage.jsonl'));
  assert.deepEqual(
    suffixes,
    Array.from({ length: suffixes.length }, (_x, i) => i + 1),
  );
  const members = [],
    ids = new Set(),
    eventIds = new Set();
  let rows = 0,
    bytes = 0,
    responseBytes = 0;
  for (const name of [...suffixes]
    .reverse()
    .map((number) => 'usage.jsonl.' + number)
    .concat('usage.jsonl')) {
    const { data, ...artifact } = await capabilityArtifactData(directory, name, 11141120);
    members.push(artifact);
    bytes += artifact.bytes;
    assert.ok(bytes <= 67108864);
    const text = new TextDecoder('utf-8', { fatal: true }).decode(data);
    assertRoutingPrivacy(text, routingSustainedPrivateValues(fixture));
    data.fill(0);
    assert.ok(!text || text.endsWith('\n'));
    for (const line of text.split('\n').filter(Boolean)) {
      assert.ok(Buffer.byteLength(line) <= 65536 && ++rows <= 40000);
      const event = parseMeteringEvent(JSON.parse(line));
      assert.equal(event.operation, 'http.request');
      assert.equal(event.parentOperationId, undefined);
      assert.equal(event.counters['http.requests']?.value, 1);
      assert.equal(event.quality.complete, true);
      assert.equal(ids.has(event.operationId), false);
      assert.equal(eventIds.has(event.eventId), false);
      ids.add(event.operationId);
      eventIds.add(event.eventId);
      assert.equal(event.counters['http.request.bytes']?.value, 0);
      responseBytes += event.counters['http.response.bytes']?.value ?? 0;
    }
  }
  assert.equal(quality.exported, quality.enqueued);
  assert.equal(rows, quality.exported);
  assert.equal(
    rows,
    expected.requests,
    'Every authenticated capability request requires exactly one HTTP usage parent',
  );
  assert.equal(responseBytes, expected.responseBytes);
  return {
    rows,
    bytes,
    members,
    httpParents: rows,
    routingChildren: 0,
    responseBytes,
    duplicateChildBytes: 0,
    coverage: 'EXACT_AUTHENTICATED_HTTP_PARENTS_NO_ROUTING_CHILD',
    completeHttpParentCoverage: true,
  };
}

/** Actual cumulative/delta histogram counts reconcile native HTTP completion events without counting repeated exports twice. */
export async function capabilitySdkHttpCount(directory) {
  const captured = await capabilityArtifactData(directory, 'otlp.jsonl', 34603008),
    text = new TextDecoder('utf-8', { fatal: true }).decode(captured.data),
    points = new Map();
  captured.data.fill(0);
  for (const line of text.split('\n').filter(Boolean))
    for (const resource of JSON.parse(line).resourceMetrics ?? [])
      for (const scope of resource.scopeMetrics ?? [])
        for (const metric of scope.metrics ?? [])
          if (metric.name === 'http.server.request.duration') {
            const temporality = metric.histogram.aggregationTemporality;
            assert.ok([1, 2].includes(temporality));
            for (const point of metric.histogram.dataPoints ?? []) {
              const count = Number(point.count);
              assert.ok(Number.isSafeInteger(count) && count >= 0);
              const key = JSON.stringify([
                resource.resource.attributes.slice().sort((a, b) => a.key.localeCompare(b.key)),
                scope.scope.name,
                (point.attributes ?? []).slice().sort((a, b) => a.key.localeCompare(b.key)),
              ]);
              const prior = points.get(key) ?? 0;
              points.set(key, temporality === 2 ? Math.max(prior, count) : prior + count);
            }
          }
  return [...points.values()].reduce((sum, value) => sum + value, 0);
}

export async function capabilityCheckpoint(directory, name, metadata, observations, fixture) {
  assert.match(name, /^[a-z0-9-]+\.json$/);
  const value = capabilityMetadata(metadata, observations);
  assertRoutingPrivacy(value, routingSustainedPrivateValues(fixture));
  const text = JSON.stringify(value, null, 2) + '\n';
  assert.ok(Buffer.byteLength(text) <= 1048576);
  await writeFile(join(directory, name), text, { flag: 'wx', mode: 0o600 });
  return value;
}
