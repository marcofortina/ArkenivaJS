// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { finished } from 'node:stream/promises';
import { Zip, ZipDeflate } from 'fflate';
import { fromBufferPromise } from 'yauzl';
import { compressionFixture } from './compression-workload.mjs';

const queueObservations = new WeakMap();
const maximumArchiveBytes = 16 * 1024 ** 2;
const maximumEntryBytes = 8 * 1024 ** 2;

/** Consume only the benchmark's finite byte sources without following paths or URLs. */
async function* bytes(input) {
  if (input instanceof Uint8Array) yield input;
  else for await (const chunk of input) yield chunk;
}

/** Direct streaming fflate and buffer-backed yauzl for the fixed approved corpus. */
export function nativeStreamingZip({ fixedTimestamp } = {}) {
  if (fixedTimestamp !== undefined) {
    assert.equal(typeof fixedTimestamp, 'string');
    const timestamp = new Date(fixedTimestamp);
    assert.ok(Number.isFinite(timestamp.getTime()));
    assert.equal(timestamp.toISOString(), fixedTimestamp);
    assert.ok(timestamp.getUTCFullYear() >= 1980 && timestamp.getUTCFullYear() <= 2099);
  }
  const observations = { maximumCallbackQueueBytes: 0 };
  const service = Object.freeze({
    async *createZip(entries) {
      const pending = [];
      let fault,
        ended = false,
        queued = 0,
        outputBytes = 0,
        entryCount = 0;
      const zip = new Zip((error, output, final) => {
        if (error) fault = error;
        else {
          pending.push(output);
          queued += output.length;
          outputBytes += output.length;
          observations.maximumCallbackQueueBytes = Math.max(
            observations.maximumCallbackQueueBytes,
            queued,
          );
          ended = final;
        }
      });
      const drain = function* () {
        assert.ifError(fault);
        assert.ok(outputBytes <= maximumArchiveBytes && queued <= 262144);
        while (pending.length) {
          const chunk = pending.shift();
          queued -= chunk.length;
          yield chunk;
        }
      };
      try {
        for await (const entry of entries) {
          assert.ok(++entryCount <= 2);
          assert.ok([compressionFixture.first, compressionFixture.second].includes(entry.path));
          const file = new ZipDeflate(entry.path, { level: 6 });
          if (fixedTimestamp !== undefined) file.mtime = new Date(fixedTimestamp);
          file.os = 3;
          file.attrs = (0o100600 << 16) >>> 0;
          zip.add(file);
          yield* drain();
          let inputBytes = 0;
          for await (const chunk of bytes(entry.data)) {
            assert.ok(chunk instanceof Uint8Array && chunk.length <= 65536);
            inputBytes += chunk.length;
            assert.ok(inputBytes <= maximumEntryBytes);
            file.push(chunk, false);
            yield* drain();
          }
          file.push(new Uint8Array(), true);
          yield* drain();
        }
        zip.end();
        yield* drain();
        assert.equal(ended, true);
      } finally {
        zip.terminate();
        pending.length = 0;
      }
    },
    async *iterateZip(input) {
      const parts = [];
      let count = 0;
      for await (const chunk of bytes(input)) {
        assert.ok(chunk instanceof Uint8Array && chunk.length <= 65536);
        count += chunk.length;
        assert.ok(count <= maximumArchiveBytes);
        parts.push(Buffer.from(chunk));
      }
      const zip = await fromBufferPromise(Buffer.concat(parts), {
        autoClose: false,
        strictFileNames: true,
        validateEntrySizes: true,
      });
      let current,
        entryCount = 0;
      try {
        for await (const entry of zip.eachEntry()) {
          assert.ok(++entryCount <= 2 && entry.uncompressedSize <= maximumEntryBytes);
          assert.ok([compressionFixture.first, compressionFixture.second].includes(entry.fileName));
          current = await zip.openReadStreamPromise(entry);
          yield {
            path: entry.fileName,
            type: 'file',
            sizeBytes: entry.uncompressedSize,
            data: current,
          };
          await finished(current);
          current = undefined;
        }
      } finally {
        if (current) {
          current.destroy();
          await finished(current).catch(() => undefined);
        }
        zip.close();
      }
    },
  });
  queueObservations.set(service, observations);
  return service;
}

/** This is the native harness callback queue, not fflate's internal memory. */
export function nativeZipQueueObservations(service) {
  const value = queueObservations.get(service);
  return value ? { ...value } : null;
}
