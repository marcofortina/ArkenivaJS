// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants, createReadStream } from 'node:fs';
import { open, lstat, readdir, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join, isAbsolute } from 'node:path';
import { TextDecoder } from 'node:util';
import { assertUpstreamPrivacy } from './routing-upstream-fixture.mjs';

/** Canonical sidecars qualify observed windows without changing SDK or usage wire schemas. */
export function upstreamArtifactMetadata(value) {
  const phase = value.phase ? value : (value.steady ?? value.result?.steady),
    summary = phase?.result,
    resource = phase?.resource,
    quality = value.sdk ?? value.result?.sdk;
  return {
    ...value,
    mode: value.mode ?? 'FIVE_PROFILES',
    environmentVersions: value.environmentVersions ?? {
      node: process.version,
      openssl: process.versions.openssl,
    },
    startedAt: value.startedAt ?? null,
    sampleCount: value.sampleCount ?? null,
    runIterationCount: 1,
    classification:
      value.planKind === 'measure' ? 'DECLARED_CONTROLLED_CAMPAIGN' : 'FUNCTIONAL_PROBE',
    measured: value.planKind === 'measure',
    timed: value.planKind === 'smoke' || value.planKind === 'measure',
    releaseGate: false,
    percentiles: summary?.latencyMs ?? null,
    throughput: summary?.throughputOpsPerSecond ?? null,
    errorRate: summary?.errorRate ?? null,
    cpuDelta: resource?.cpuDeltaMicros ?? null,
    rssStatistics: resource?.memoryBytes ?? null,
    queueDropCount: {
      scheduler: summary?.schedulingDrops ?? null,
      saturation: summary?.saturationDrops ?? null,
      sdkSpans: quality?.sdk?.droppedSpans ?? null,
      sdkMetrics: quality?.sdk?.droppedMetrics ?? null,
      usage: quality?.meter?.dropped ?? null,
    },
    measurementCoverage: {
      traffic:
        'Co-located gateway, approved HTTPS target, owned clients, scheduler and raw recording; setup, verification and exporter flush are separate',
      supervisor:
        'Complete owned worker lifecycle including preload, setup, verification, traffic, export and physical retirement; not additive with traffic resources',
      exclusions: [
        'parent issuer/collector resources',
        'independent authorization/resolution CPU or spans',
        'internal pool queue pressure',
        'per-tenant resources',
        'wire-byte accounting',
      ],
      aggregation:
        'Phase statistics remain per-profile and per-window; no pooled percentiles, summed nested resources or calibrated overhead',
    },
  };
}

/** Safe failure codes retain causal stages without error messages, payloads or private paths. */
export function upstreamFailure(stage, error) {
  return {
    stage,
    name: ['Error', 'AssertionError', 'TypeError', 'AbortError'].includes(error?.name)
      ? error.name
      : 'Error',
    code:
      typeof error?.code === 'string' && /^(?:ERR|EK|E)[A-Z_0-9]{1,80}$/.test(error.code)
        ? error.code
        : 'UNCLASSIFIED',
  };
}

/** Each bounded owned cleanup is attempted even when a preceding owner rejects close. */
export async function closeUpstreamResources(steps) {
  assert.ok(Array.isArray(steps) && steps.length <= 8);
  const failures = [];
  for (const [stage, close] of steps) {
    try {
      await close();
    } catch (error) {
      failures.push(upstreamFailure(stage, error));
    }
  }
  return failures;
}
export async function saveUpstreamEvidence(directory, name, value, fixture) {
  assert.match(name, /^[a-z0-9-]+\.json$/);
  assert.ok(isAbsolute(directory));
  assertUpstreamPrivacy(value, fixture);
  const encoded = JSON.stringify(upstreamArtifactMetadata(value), null, 2) + '\n';
  assert.ok(Buffer.byteLength(encoded) <= 1048576);
  await writeFile(join(directory, name), encoded, { flag: 'wx', mode: 0o600 });
}

/** Stream all owned default rotations oldest first; HTTP entity and physical upstream bytes stay distinct. */
export async function readUpstreamUsage(directory, fixture) {
  const { parseMeteringEvent } = await import('@arkenivajs/metering');
  const ownership = await lstat(directory, { bigint: true });
  assert.ok(
    ownership.isDirectory() &&
      ownership.uid === BigInt(process.getuid()) &&
      (ownership.mode & 0o077n) === 0n,
  );
  const contents = await readdir(directory);
  for (const name of contents.filter(
    (name) => name.startsWith('usage.jsonl') && name !== 'usage.jsonl.lock',
  ))
    assert.match(name, /^usage\.jsonl(?:\.[1-5])?$/);
  const names = contents.filter((name) => /^usage\.jsonl(?:\.[1-5])?$/.test(name));
  assert.ok(names.includes('usage.jsonl'));
  const suffixes = names
    .filter((name) => name !== 'usage.jsonl')
    .map((name) => Number(name.split('.').at(-1)))
    .sort((a, b) => a - b);
  assert.deepEqual(
    suffixes,
    Array.from({ length: suffixes.length }, (_, index) => index + 1),
  );
  const parents = new Map(),
    children = [],
    ids = new Set(),
    members = [];
  let totalBytes = 0,
    totalRows = 0;
  for (const name of [
    ...suffixes.reverse().map((index) => 'usage.jsonl.' + index),
    'usage.jsonl',
  ]) {
    const file = join(directory, name);
    const handle = await open(
        file,
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      ),
      digest = createHash('sha256');
    let bytes = 0,
      rows = 0,
      tail = '';
    const decode = new TextDecoder('utf-8', { fatal: true });
    const line = (encoded) => {
      assert.ok(encoded.length > 0 && Buffer.byteLength(encoded) <= 65536);
      assertUpstreamPrivacy(encoded, fixture);
      const event = parseMeteringEvent(JSON.parse(encoded));
      assert.equal(ids.has(event.operationId), false);
      ids.add(event.operationId);
      assert.ok(++totalRows <= 40000);
      rows++;
      if (event.operation === 'http.request') parents.set(event.operationId, event);
      else {
        assert.equal(event.operation, 'orders.partner');
        assert.equal(event.counters['tenant.routing.operations'].value, 1);
        assert.equal(
          event.counters['http.response.bytes'],
          undefined,
          'Downstream entity bytes belong only to HTTP parents',
        );
        assert.equal(event.counters['http.request.bytes'], undefined);
        children.push(event);
      }
    };
    try {
      const initial = await lstat(file, { bigint: true });
      assert.ok(
        initial.isFile() &&
          initial.uid === BigInt(process.getuid()) &&
          initial.nlink === 1n &&
          (initial.mode & 0o077n) === 0n,
      );
      const held = await handle.stat({ bigint: true });
      for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'])
        assert.equal(held[key], initial[key]);
      const stream = createReadStream(file, {
        fd: handle.fd,
        autoClose: false,
        highWaterMark: 65536,
      });
      for await (const chunk of stream) {
        bytes += chunk.length;
        totalBytes += chunk.length;
        assert.ok(totalBytes <= 67108864);
        digest.update(chunk);
        tail += decode.decode(chunk, { stream: true });
        const lines = tail.split('\n');
        tail = lines.pop();
        for (const encoded of lines) line(encoded);
        assert.ok(Buffer.byteLength(tail) <= 65536);
      }
      tail += decode.decode();
      assert.equal(tail, '', 'Usage JSONL must end at a complete record');
      const after = await handle.stat({ bigint: true }),
        path = await lstat(file, { bigint: true });
      for (const key of ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']) {
        assert.equal(after[key], initial[key]);
        assert.equal(path[key], initial[key]);
      }
      assert.equal(BigInt(bytes), initial.size);
      members.push({ file: name, bytes, rows, sha256: digest.digest('hex') });
    } finally {
      await handle.close();
    }
  }
  for (const child of children) {
    const parent = parents.get(child.parentOperationId);
    assert.ok(parent);
    assert.equal(child.tenantId, parent.tenantId);
    assert.equal(child.requestId, parent.requestId);
    if (child.status === 'ok') {
      assert.equal(child.quality.complete, true);
      assert.equal(child.counters['http.client.response.bytes'].value, 25);
      assert.equal(parent.counters['http.response.bytes'].value, 25);
    }
  }
  return {
    rows: totalRows,
    bytes: totalBytes,
    members,
    httpParents: parents.size,
    routingChildren: children.length,
    successfulChildren: children.filter((child) => child.status === 'ok').length,
    duplicateDownstreamChildByteCounters: 0,
    physicalUpstreamByteOwner: 'orders.partner',
    downstreamEntityByteOwner: 'http.request',
    monetaryCosts: null,
  };
}
