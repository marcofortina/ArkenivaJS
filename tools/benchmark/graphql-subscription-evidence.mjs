// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { lstat, open, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { parseMeteringEvent } from '@arkenivajs/metering';

export const subscriptionScenarioId = 'graphql-subscription-wss-test-only-local-source';

/** Retain bounded original/cleanup cause codes without messages, stacks or application values. */
export function subscriptionFailure(stage, error) {
  const pending = [error],
    seen = new Set(),
    codes = [];
  for (let index = 0; index < pending.length && index < 16; index++) {
    const current = pending[index];
    if (!current || typeof current !== 'object' || seen.has(current)) continue;
    seen.add(current);
    const field = (name) => Object.getOwnPropertyDescriptor(current, name)?.value;
    const code = field('code');
    if (
      typeof code === 'string' &&
      (/^(?:EK|ERR)_[A-Z_]{1,64}$/.test(code) ||
        ['EEXIST', 'EACCES', 'ENOSPC', 'EIO', 'ENOENT'].includes(code))
    )
      codes.push(code);
    pending.push(field('cause'));
    const errors = field('errors');
    if (Array.isArray(errors)) pending.push(...errors.slice(0, 16));
  }
  return { stage, code: codes[0] ?? 'UNCLASSIFIED', causeCodes: [...new Set(codes)] };
}

/** Sidecars bind stock SDK/usage formats without changing their public schemas. */
export function subscriptionArtifactMetadata(metadata, observations = {}) {
  return {
    ...metadata,
    scenarioId: subscriptionScenarioId,
    fixtureClassification: 'process-local-test-only',
    sampleCount: observations.sampleCount ?? 0,
    runIterationCount: 1,
    percentiles: observations.percentiles ?? null,
    throughput: observations.throughput ?? null,
    errorRate: observations.errorRate ?? null,
    cpuDelta: observations.resource?.cpuDeltaMicros ?? null,
    rssStatistics: observations.resource?.memoryBytes ?? null,
    queueDropCount: observations.queueDropCount ?? null,
    measurementCoverage: {
      worker:
        'Owned server and clients after module import, including setup, idle observations, warmup, delivery, raw receipt fsync, SDK flush and server/client cleanup; endpoints precede GC delivery drain, raw handle close and sidecar finalization',
      supervisor:
        'Complete owned child lifecycle including shared module/native preloads, bridge and retirement; excludes issuer/collector parent',
      unsupported: [
        'per-tenant CPU/RAM',
        'per-connection RAM',
        'external broker resources',
        'shared-production delivery',
        'kernel send-buffer saturation',
      ],
    },
    ...observations,
    classification: metadata.kind === 'sustained' ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured: metadata.kind === 'sustained',
    timed: Boolean(
      observations.sampleCount > 0 ||
      observations.resource?.elapsedMs > 0 ||
      observations.profiles?.some((profile) => profile.timed),
    ),
    releaseGate: false,
  };
}

export async function saveSubscriptionCheckpoint(directory, name, metadata, observations) {
  assert.match(name, /^[A-Za-z0-9-]+\.json$/);
  const value = subscriptionArtifactMetadata(metadata, observations),
    encoded = JSON.stringify(value, null, 2) + '\n';
  assert.ok(Buffer.byteLength(encoded) <= 1048576);
  await writeFile(join(directory, name), encoded, { mode: 0o600, flag: 'wx' });
  return value;
}

const same = (a, b) =>
  ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]);
const owned = (info) =>
  info.isFile() &&
  info.nlink === 1n &&
  (info.mode & 0o077n) === 0n &&
  (!process.getuid || info.uid === BigInt(process.getuid()));

/** Empty stock OTLP is expected with instrumentation off; sources remain strictly nonempty. */
export async function captureSubscriptionArtifact(directory, name, maximumBytes) {
  assert.match(name, /^(?:otlp\.jsonl|(?:BASELINE|FRAMEWORK|STANDARD|DETAILED)-delivery\.jsonl)$/);
  assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes >= 0 && maximumBytes <= 34603008);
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

/** Read only quiescent, contiguous, owned JSONL rotations, oldest first, with finite streaming bounds. */
export async function captureSubscriptionUsage(directory, destination) {
  const parent = await lstat(directory, { bigint: true });
  assert.ok(
    parent.isDirectory() &&
      (parent.mode & 0o077n) === 0n &&
      (!process.getuid || parent.uid === BigInt(process.getuid())),
  );
  const names = (await readdir(directory)).filter(
    (name) => name.startsWith('usage.jsonl') && name !== 'usage.jsonl.lock',
  );
  assert.ok(names.includes('usage.jsonl'));
  const suffixes = names
    .filter((name) => name !== 'usage.jsonl')
    .map((name) => {
      assert.match(name, /^usage\.jsonl\.[1-9][0-9]{0,2}$/);
      const suffix = Number(name.slice('usage.jsonl.'.length));
      assert.ok(suffix >= 1 && suffix <= 100);
      return suffix;
    })
    .sort((a, b) => a - b);
  assert.ok(suffixes.every((suffix, index) => suffix === index + 1));
  const ordered = [...suffixes]
    .reverse()
    .map((suffix) => 'usage.jsonl.' + suffix)
    .concat('usage.jsonl');
  const parents = new Map(),
    children = [],
    identities = new Set(),
    members = [];
  let bytes = 0,
    rows = 0,
    sourceChildren = 0,
    eventChildren = 0;
  const line = (encoded) => {
    assert.ok(encoded.length > 0 && Buffer.byteLength(encoded) <= 65536);
    assert.ok(++rows <= 30000);
    const event = parseMeteringEvent(JSON.parse(encoded));
    assert.equal(identities.has(event.operationId), false);
    identities.add(event.operationId);
    if (event.operation === 'graphql.subscription.connection')
      parents.set(event.operationId, { tenantId: event.tenantId, requestId: event.requestId });
    else {
      assert.ok(
        ['graphql.subscription.source', 'graphql.subscription.event'].includes(event.operation),
      );
      assert.ok(Object.values(event.counters).every((counter) => counter.unit !== 'bytes'));
      children.push({
        parentOperationId: event.parentOperationId,
        tenantId: event.tenantId,
        requestId: event.requestId,
      });
      if (event.operation.endsWith('.source')) sourceChildren++;
      else eventChildren++;
    }
  };
  for (const name of ordered) {
    const path = join(directory, name);
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let copy;
    const digest = createHash('sha256'),
      decoder = new TextDecoder('utf-8', { fatal: true });
    const beforeRows = rows;
    let memberBytes = 0,
      tail = '';
    try {
      const initial = await lstat(path, { bigint: true });
      assert.ok(owned(initial) && initial.size <= 11141120n);
      const before = await file.stat({ bigint: true });
      assert.ok(owned(before) && same(initial, before));
      if (destination)
        copy = await open(
          join(destination, name),
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
          0o600,
        );
      for await (const chunk of file.createReadStream({ autoClose: false, highWaterMark: 16384 })) {
        bytes += chunk.length;
        memberBytes += chunk.length;
        assert.ok(bytes <= 67108864);
        digest.update(chunk);
        if (copy) await copy.writeFile(chunk);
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
      if (copy) await copy.sync();
      members.push({
        file: name,
        bytes: memberBytes,
        rows: rows - beforeRows,
        sha256: digest.digest('hex'),
      });
    } finally {
      await copy?.close();
      await file.close();
    }
  }
  assert.ok(rows > 0);
  for (const child of children) {
    const parent = parents.get(child.parentOperationId);
    assert.ok(parent);
    assert.equal(parent.tenantId, child.tenantId);
    assert.equal(parent.requestId, child.requestId);
  }
  assert.deepEqual(
    (await readdir(directory))
      .filter((name) => name.startsWith('usage.jsonl') && name !== 'usage.jsonl.lock')
      .sort(),
    [...names].sort(),
  );
  const after = await lstat(directory, { bigint: true });
  assert.ok(parent.dev === after.dev && parent.ino === after.ino);
  return {
    members,
    bytes,
    rows,
    connectionParents: parents.size,
    sourceChildren,
    eventChildren,
    duplicateChildByteCounters: 0,
  };
}

/** Complete rounds are fsynced before later SDK/quality/cleanup gates can fail. */
export async function createSubscriptionRawCapture(directory, mode) {
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  const filename = mode + '-delivery.jsonl',
    handle = await open(
      join(directory, filename),
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
  const hash = createHash('sha256'),
    identities = new Set();
  let bytes = 0,
    rows = 0,
    closed = false;
  return {
    async append(values) {
      assert.equal(closed, false);
      const encoded = values
        .map((row) => {
          assert.deepEqual(Object.keys(row), ['connection', 'event', 'latencyMs']);
          assert.ok(
            Number.isSafeInteger(row.connection) &&
              row.connection >= 0 &&
              row.connection < 100 &&
              Number.isSafeInteger(row.event) &&
              row.event >= 0 &&
              row.event < 180 &&
              Number.isFinite(row.latencyMs) &&
              row.latencyMs >= 0,
          );
          const key = row.connection + ':' + row.event;
          assert.equal(identities.has(key), false);
          identities.add(key);
          return JSON.stringify(row) + '\n';
        })
        .join('');
      const value = Buffer.from(encoded);
      assert.ok(rows + values.length <= 18000 && bytes + value.length <= 2097152);
      await handle.writeFile(value);
      await handle.sync();
      rows += values.length;
      bytes += value.length;
      hash.update(value);
    },
    snapshot: () => ({ file: filename, rows, bytes, sha256: hash.copy().digest('hex') }),
    async close() {
      if (closed) return;
      closed = true;
      await handle.close();
    },
  };
}
