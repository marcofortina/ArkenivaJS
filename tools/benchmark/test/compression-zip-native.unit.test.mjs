// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { zipSync, unzipSync } from 'fflate';
import { nativeStreamingZip, nativeZipQueueObservations } from '../compression-zip-native.mjs';
import { collect, entries, compressionFixture } from '../compression-workload.mjs';

test('Streaming native ZIP creation preserves the two approved files through independent decoding', async () => {
  const native = nativeStreamingZip(),
    encoded = await collect(native.createZip(entries())),
    decoded = unzipSync(encoded);
  assert.deepEqual(
    Object.keys(decoded),
    entries().map((entry) => entry.path),
  );
  for (const entry of entries()) assert.deepEqual(Buffer.from(decoded[entry.path]), entry.data);
  const queue = nativeZipQueueObservations(native);
  assert.ok(queue.maximumCallbackQueueBytes > 0 && queue.maximumCallbackQueueBytes <= 262144);
  assert.equal(nativeZipQueueObservations({}), null);
});

test('Buffer-backed native ZIP iteration exhausts a fragmented archive source and each binary entry', async () => {
  const native = nativeStreamingZip(),
    archive = zipSync(Object.fromEntries(entries().map((entry) => [entry.path, entry.data]))),
    original = Buffer.from(archive),
    result = [];
  let retired = false;
  const source = (async function* () {
    try {
      for (let offset = 0; offset < archive.length; offset += 64)
        yield archive.subarray(offset, offset + 64);
    } finally {
      retired = true;
    }
  })();
  for await (const entry of native.iterateZip(source)) {
    assert.equal(retired, true);
    assert.equal(entry.type, 'file');
    const data = await collect(entry.data);
    assert.equal(entry.sizeBytes, data.length);
    result.push({ path: entry.path, data });
  }
  assert.deepEqual(result, entries());
  assert.deepEqual(Buffer.from(archive), original);
});

test('Returning a native ZIP iterator destroys an outstanding entry before another archive opens', async () => {
  const native = nativeStreamingZip(),
    archive = zipSync(Object.fromEntries(entries().map((entry) => [entry.path, entry.data]))),
    iterator = native.iterateZip(archive),
    first = await iterator.next();
  assert.equal(first.done, false);
  const stream = first.value.data;
  await iterator.return();
  assert.equal(stream.destroyed, true);
  assert.equal(stream.closed, true);
  const checked = [];
  for await (const entry of native.iterateZip(archive))
    checked.push({ path: entry.path, data: await collect(entry.data) });
  assert.deepEqual(checked, entries());
});

test('Cancelling a started streaming native ZIP producer retires both input iterators before EOF', async () => {
  const native = nativeStreamingZip(),
    block = randomBytes(65536),
    observed = { pulls: 0, dataRetired: false, entriesRetired: false };
  const input = (async function* () {
    try {
      yield {
        path: compressionFixture.first,
        data: (async function* () {
          try {
            for (let index = 0; index < 128; index++) {
              observed.pulls++;
              const offset = (index % 16) * 4096;
              yield block.subarray(offset, offset + 4096);
            }
          } finally {
            observed.dataRetired = true;
          }
        })(),
      };
    } finally {
      observed.entriesRetired = true;
    }
  })();
  const output = native.createZip(input);
  while (observed.pulls === 0) assert.equal((await output.next()).done, false);
  assert.ok(observed.pulls < 128);
  assert.equal(observed.dataRetired, false);
  await output.return();
  assert.equal(observed.dataRetired, true);
  assert.equal(observed.entriesRetired, true);
});

test('The native reference rejects foreign names, oversized chunks and invalid archive metadata', async () => {
  const native = nativeStreamingZip();
  await assert.rejects(collect(native.createZip([{ path: 'unapproved', data: new Uint8Array() }])));
  await assert.rejects(
    collect(native.createZip([{ path: compressionFixture.first, data: new Uint8Array(65537) }])),
  );
  await assert.rejects(async () => {
    for await (const entry of native.iterateZip(new Uint8Array([1, 2, 3])))
      await collect(entry.data);
  });
});

test('Fixed native ZIP timestamps reproduce fixture bytes without changing process clocks', async () => {
  const originalZone = process.env.TZ;
  const native = nativeStreamingZip({ fixedTimestamp: '2026-01-01T00:00:00.000Z' });
  const first = await collect(native.createZip(entries()));
  const second = await collect(native.createZip(entries()));
  assert.deepEqual(first, second);
  assert.equal(process.env.TZ, originalZone);
  for (const fixedTimestamp of ['invalid', '2026-01-01', '1970-01-01T00:00:00.000Z', null])
    assert.throws(() => nativeStreamingZip({ fixedTimestamp }));
});
