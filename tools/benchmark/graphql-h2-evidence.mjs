// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { lstat, open, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { parseMeteringEvent } from '@arkenivajs/metering';

const same = (a, b) =>
  ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]);
const owned = (item) =>
  item.isFile() &&
  item.nlink === 1n &&
  (item.mode & 0o077n) === 0n &&
  (!process.getuid || item.uid === BigInt(process.getuid()));

/** Empty disabled SDK streams are valid artifacts; capture identity and every byte without reopening. */
export async function captureGraphqlH2Artifact(directory, name, maximumBytes) {
  assert.match(name, /^(?:(?:latency|wire|otlp)\.jsonl|usage\.jsonl(?:\.[1-9][0-9]{0,2})?)$/);
  assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes >= 0 && maximumBytes <= 67108864);
  const path = join(directory, name);
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK),
    hash = createHash('sha256');
  let bytes = 0;
  try {
    const initial = await lstat(path, { bigint: true });
    assert.ok(owned(initial) && initial.size <= BigInt(maximumBytes));
    assert.ok(same(initial, await file.stat({ bigint: true })));
    for await (const chunk of file.createReadStream({ autoClose: false, highWaterMark: 16384 })) {
      bytes += chunk.length;
      assert.ok(bytes <= maximumBytes);
      hash.update(chunk);
    }
    assert.equal(BigInt(bytes), initial.size);
    assert.ok(
      same(initial, await file.stat({ bigint: true })) &&
        same(initial, await lstat(path, { bigint: true })),
    );
    return { file: name, bytes, sha256: hash.digest('hex') };
  } finally {
    await file.close();
  }
}

/** Read quiescent stock SDK rotations oldest-first; no schema rewrite or retention change. */
export async function captureGraphqlH2Usage(
  directory,
  privateValues,
  maximumRows = 100000,
  maximumBytes = 67108864,
) {
  assert.ok(Number.isSafeInteger(maximumRows) && maximumRows >= 1 && maximumRows <= 1000000);
  assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes >= 1 && maximumBytes <= 268435456);
  const parent = await lstat(directory, { bigint: true });
  assert.ok(
    parent.isDirectory() &&
      (parent.mode & 0o077n) === 0n &&
      (!process.getuid || parent.uid === BigInt(process.getuid())),
  );
  const inventory = () =>
    readdir(directory).then((names) =>
      names.filter((name) => name.startsWith('usage.jsonl') && name !== 'usage.jsonl.lock').sort(),
    );
  const names = await inventory();
  assert.ok(names.includes('usage.jsonl'));
  const suffixes = names
    .filter((name) => name !== 'usage.jsonl')
    .map((name) => {
      assert.match(name, /^usage\.jsonl\.[1-9][0-9]{0,2}$/);
      const number = Number(name.slice('usage.jsonl.'.length));
      assert.ok(number <= 100);
      return number;
    })
    .sort((a, b) => a - b);
  assert.ok(suffixes.every((number, index) => number === index + 1));
  const order = [...suffixes]
    .reverse()
    .map((number) => 'usage.jsonl.' + number)
    .concat('usage.jsonl');
  const parents = new Map(),
    children = [],
    identities = new Set(),
    eventIdentities = new Set(),
    members = [],
    totalHash = createHash('sha256');
  let bytes = 0,
    rows = 0;
  const line = (encoded) => {
    assert.ok(encoded.length > 0 && Buffer.byteLength(encoded) <= 65536);
    assert.ok(++rows <= maximumRows);
    for (const value of privateValues)
      assert.equal(encoded.includes(value), false, 'Private GraphQL input reached usage');
    const event = parseMeteringEvent(JSON.parse(encoded));
    assert.equal(eventIdentities.has(event.eventId), false);
    eventIdentities.add(event.eventId);
    assert.equal(identities.has(event.operationId), false);
    identities.add(event.operationId);
    if (event.operation === 'POST /graphql')
      parents.set(event.operationId, { tenantId: event.tenantId, requestId: event.requestId });
    else {
      assert.ok(event.operation.startsWith('graphql.'));
      assert.ok(Object.values(event.counters).every((counter) => counter.unit !== 'bytes'));
      children.push({
        parentOperationId: event.parentOperationId,
        tenantId: event.tenantId,
        requestId: event.requestId,
      });
    }
  };
  for (const name of order) {
    const path = join(directory, name);
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK),
      digest = createHash('sha256'),
      decoder = new TextDecoder('utf-8', { fatal: true });
    let memberBytes = 0,
      tail = '';
    const beforeRows = rows;
    try {
      const initial = await lstat(path, { bigint: true });
      assert.ok(owned(initial) && initial.size <= 11141120n);
      assert.ok(same(initial, await file.stat({ bigint: true })));
      for await (const chunk of file.createReadStream({ autoClose: false, highWaterMark: 16384 })) {
        bytes += chunk.length;
        memberBytes += chunk.length;
        assert.ok(bytes <= maximumBytes);
        digest.update(chunk);
        totalHash.update(chunk);
        tail += decoder.decode(chunk, { stream: true });
        let end;
        while ((end = tail.indexOf('\n')) !== -1) {
          line(tail.slice(0, end));
          tail = tail.slice(end + 1);
        }
        assert.ok(Buffer.byteLength(tail) <= 65536);
      }
      tail += decoder.decode();
      assert.equal(tail, '', 'Owned usage records must end with a complete line');
      assert.equal(BigInt(memberBytes), initial.size);
      assert.ok(
        same(initial, await file.stat({ bigint: true })) &&
          same(initial, await lstat(path, { bigint: true })),
      );
      members.push({
        file: name,
        bytes: memberBytes,
        rows: rows - beforeRows,
        sha256: digest.digest('hex'),
      });
    } finally {
      await file.close();
    }
  }
  assert.ok(rows > 0);
  for (const child of children) {
    const parent = parents.get(child.parentOperationId);
    assert.ok(parent);
    assert.equal(child.tenantId, parent.tenantId);
    assert.equal(child.requestId, parent.requestId);
  }
  assert.deepEqual(await inventory(), names);
  const after = await lstat(directory, { bigint: true });
  assert.ok(parent.dev === after.dev && parent.ino === after.ino);
  return {
    members,
    bytes,
    rows,
    sha256: totalHash.digest('hex'),
    httpParents: parents.size,
    graphqlChildren: children.length,
    correctlyParented: children.length,
    duplicateChildByteCounters: 0,
  };
}

/** Sidecars bind immutable stock formats to the profile's actual traffic/resource scope. */
export function graphqlH2ArtifactMetadata(metadata, report, artifact) {
  const measurement = report.measurement,
    resource = report.resource,
    telemetry = report.instrumentation?.telemetry,
    meter = report.instrumentation?.meter;
  const drops = [
    Number.isSafeInteger(measurement?.schedulingDrops) &&
    Number.isSafeInteger(measurement?.saturationDrops)
      ? measurement.schedulingDrops + measurement.saturationDrops
      : null,
    telemetry ? telemetry.droppedSpans + telemetry.droppedMetrics : null,
    meter?.dropped ?? null,
  ].filter((value) => value !== null);
  return {
    ...metadata,
    mode: report.mode ?? metadata.mode,
    releaseGate: false,
    classification: metadata.kind === 'measure' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: metadata.kind === 'measure',
    timed: report.timed ?? Boolean(report.rawArtifact?.count || resource?.elapsedMs > 0),
    artifact,
    sampleCount: measurement?.completed ?? report.rawArtifact?.count ?? 0,
    runIterationCount: 1,
    percentiles: measurement?.latencyMs ?? null,
    throughput: measurement?.throughputOpsPerSecond ?? null,
    errorRate: measurement?.errorRate ?? null,
    cpuDelta: resource?.cpuDeltaMicros ?? null,
    rssStatistics: resource?.memoryBytes ?? null,
    queueDropCount: drops.length ? drops.reduce((sum, count) => sum + count, 0) : null,
    measurementCoverage: {
      traffic:
        'One selected fixed-offer scalar window: co-located fresh-TLS client/server, physical retirement and raw recording before GC delivery drain',
      resource: resource
        ? 'Worker process only; excludes parent issuer/collector, supervisor, final raw flush/hash and SDK export'
        : null,
      artifact: artifact?.scope ?? null,
      queueDropSources: {
        scheduler:
          Number.isSafeInteger(measurement?.schedulingDrops) &&
          Number.isSafeInteger(measurement?.saturationDrops)
            ? measurement.schedulingDrops + measurement.saturationDrops
            : null,
        telemetry: telemetry ? telemetry.droppedSpans + telemetry.droppedMetrics : null,
        meter: meter?.dropped ?? null,
      },
      statisticsOrigin:
        'Profile steady-traffic summary; stock SDK/OTLP records also include verification, warmup and final export, so these are not per-usage-row latency/CPU estimates',
      unsupported: [
        'per-tenant CPU/RAM',
        'framework-only CPU',
        'persistent-H2 multiplexing capacity',
        'calibrated overhead',
        'repetition/soak acceptance',
      ],
    },
  };
}

export async function saveGraphqlH2ArtifactMetadata(directory, metadata, report, artifact) {
  assert.match(
    artifact.file,
    /^(?:(?:latency|wire|otlp)\.jsonl|usage\.jsonl(?:\.[1-9][0-9]{0,2})?)$/,
  );
  const value = graphqlH2ArtifactMetadata(metadata, report, artifact),
    encoded = JSON.stringify(value, null, 2) + '\n';
  assert.ok(Buffer.byteLength(encoded) <= 1048576);
  const name = 'artifact-' + artifact.file.replace(/[^A-Za-z0-9]+/g, '-') + '.metadata.json';
  await writeFile(join(directory, name), encoded, { flag: 'wx', mode: 0o600 });
  return name;
}
