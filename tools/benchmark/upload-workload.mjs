// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { request } from 'node:http';
import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { setImmediate } from 'node:timers';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import Fastify from 'fastify';
import multipart from '@fastify/multipart';
import { createUploadSource, maximumUploadProbeBytes } from './upload-source.mjs';

export const uploadPolicy = {
  maxRequestBytes: 1048576,
  maxFileBytes: 262144,
  maxFiles: 2,
  maxFields: 1,
  maxFieldBytes: 1024,
  maxParts: 3,
  allowedMediaTypes: ['application/octet-stream'],
};
export const uploadResponse = {
  type: 'object',
  properties: {
    bytes: { type: 'integer' },
    digests: { type: 'array', items: { type: 'string' } },
    order: { type: 'array', items: { type: 'string' } },
    note: { type: 'string' },
  },
  required: ['bytes', 'digests', 'order', 'note'],
  additionalProperties: false,
};

/** Both adapters digest actual consumed chunks; neither buffers complete files. */
async function consume(source, native, observation) {
  let bytes = 0,
    note = '';
  const digests = [],
    order = [];
  for await (const part of source) {
    const file = native ? part.type === 'file' : part.kind === 'file';
    const name = native ? part.fieldname : part.fieldName;
    order.push((file ? 'file:' : 'field:') + name);
    if (!file) {
      note = part.value;
      if (observation) observation.fieldBytes += Buffer.byteLength(part.value, 'utf8');
      continue;
    }
    const hash = createHash('sha256');
    const input = native ? part.file : part.stream;
    if (observation?.current) {
      const current = observation.current;
      const sink = new Writable({
        highWaterMark: 4096,
        write(chunk, _encoding, done) {
          current.firstFileByteMs ??= performance.now() - current.started;
          current.sinkPeakQueuedBytes = Math.max(current.sinkPeakQueuedBytes, sink.writableLength);
          current.largestSinkChunkBytes = Math.max(current.largestSinkChunkBytes, chunk.length);
          current.sinkChunks++;
          bytes += chunk.length;
          hash.update(chunk);
          // A cooperative application sink makes actual stream pressure observable.
          setImmediate(done);
        },
      });
      assert.equal(sink.writableHighWaterMark, 4096);
      await pipeline(Readable.from(input, { objectMode: false, highWaterMark: 16384 }), sink);
      assert.equal(sink.writableFinished, true);
      assert.equal(sink.closed, true);
      current.closedSinks++;
    } else
      for await (const chunk of input) {
        bytes += chunk.byteLength;
        hash.update(chunk);
      }
    if (native) assert.equal(part.file.truncated, false);
    digests.push(hash.digest('hex'));
  }
  if (observation) {
    observation.completedRequests++;
    observation.completedFiles += digests.length;
    observation.completedParts += order.length;
    observation.fileBytes += bytes;
  }
  return { bytes, digests, order, note };
}

export function uploadObservation() {
  return {
    completedRequests: 0,
    completedFiles: 0,
    completedParts: 0,
    fileBytes: 0,
    fieldBytes: 0,
  };
}

export function uploadProbePolicy(fileBytes) {
  assert.ok(
    Number.isSafeInteger(fileBytes) && fileBytes >= 1 && fileBytes <= maximumUploadProbeBytes,
  );
  return Object.freeze({
    ...uploadPolicy,
    // Native Busboy signals its limit at equality; the target file stays one byte below it.
    maxFileBytes: Math.max(uploadPolicy.maxFileBytes, fileBytes + 1),
    maxRequestBytes: Math.max(uploadPolicy.maxRequestBytes, fileBytes + 65536),
  });
}

export function uploadSettings(observation, policy = uploadPolicy) {
  return {
    routes: [
      {
        path: '/uploads',
        method: 'POST',
        policy,
        auth: {
          required: false,
          reason: 'Owned loopback protocol comparison with synthetic nonsecret input only',
        },
        responseSchema: uploadResponse,
        handler: (input) => consume(input.parts, false, observation),
      },
    ],
  };
}

export async function nativeUpload({ policy = uploadPolicy, requestTimeoutMs } = {}) {
  const observation = uploadObservation();
  const server = Fastify({
    logger: false,
    bodyLimit: policy.maxRequestBytes,
    ...(requestTimeoutMs === undefined ? {} : { requestTimeout: requestTimeoutMs }),
  });
  server.register(multipart, {
    limits: {
      fileSize: policy.maxFileBytes,
      files: policy.maxFiles,
      fields: policy.maxFields,
      fieldSize: policy.maxFieldBytes,
      parts: policy.maxParts,
    },
  });
  server.post('/uploads', { schema: { response: { 200: uploadResponse } } }, (input) =>
    consume(input.parts(), true, observation),
  );
  try {
    await server.listen({ host: '127.0.0.1', port: 0 });
  } catch (error) {
    await server.close();
    throw error;
  }
  return {
    address: () => 'http://127.0.0.1:' + server.server.address().port,
    close: () => server.close(),
    observation,
  };
}

function envelope(fixture) {
  const boundary = 'arkenivajs-owned-multipart-boundary';
  const prefix = Buffer.from(
    '--' + boundary + '\r\nContent-Disposition: form-data; name="note"\r\n\r\n',
  );
  const note = Buffer.from(fixture.note, 'utf8');
  const fileHeader = Buffer.from(
    '\r\n--' +
      boundary +
      '\r\nContent-Disposition: form-data; name="document"; filename="owned.bin"\r\nContent-Type: application/octet-stream\r\n\r\n',
  );
  const suffix = Buffer.from(
    '\r\n--' +
      boundary +
      '\r\nContent-Disposition: form-data; name="empty"; filename="empty.bin"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n--' +
      boundary +
      '--\r\n',
  );
  return { boundary, prefix, note, fileHeader, suffix };
}

function uploadOrigin(service) {
  const origin = new URL(service.address());
  assert.equal(origin.protocol, 'http:');
  assert.equal(origin.hostname, '127.0.0.1');
  assert.ok(origin.port.length > 0);
  return origin;
}

/** Construct a fresh single-pass multipart source for each actual network transfer. */
export async function sendUpload(service, fixture, fragmented) {
  const origin = uploadOrigin(service),
    payload = Buffer.from(fixture.marker.repeat(4096), 'utf8'),
    { boundary, prefix, note, fileHeader, suffix } = envelope(fixture);
  assert.ok(payload.length > 65536 && payload.length <= uploadPolicy.maxFileBytes);
  let consumed = false,
    emittedBytes = 0;
  const source = Readable.from(
    (async function* () {
      assert.equal(consumed, false);
      consumed = true;
      for (const section of [prefix, note, fileHeader, payload, suffix]) {
        let offset = 0,
          turn = 0;
        while (offset < section.length) {
          const size = fragmented ? (section === note ? 1 : [1, 7, 1024, 8192][turn++ % 4]) : 8192;
          const chunk = section.subarray(offset, offset + size);
          offset += chunk.length;
          emittedBytes += chunk.length;
          yield chunk;
        }
      }
    })(),
    { objectMode: false, highWaterMark: 16384 },
  );
  let outgoing;
  const response = new Promise((resolve, reject) => {
    outgoing = request(
      new URL('/uploads', origin),
      {
        method: 'POST',
        agent: false,
        signal: AbortSignal.timeout(5000),
        headers: { 'content-type': 'multipart/form-data; boundary=' + boundary },
      },
      (incoming) => {
        let body = '';
        incoming.on('data', (chunk) => {
          body += chunk.toString('utf8');
          if (Buffer.byteLength(body) > 4096)
            incoming.destroy(new Error('The upload receipt exceeds its capacity'));
        });
        incoming.once('error', reject);
        incoming.once('end', () => {
          try {
            assert.equal(incoming.statusCode, 200);
            resolve(JSON.parse(body));
          } catch (error) {
            reject(error);
          }
        });
      },
    );
    outgoing.once('error', reject);
  });
  const [receipt] = await Promise.all([response, pipeline(source, outgoing)]);
  assert.equal(
    emittedBytes,
    prefix.length + note.length + fileHeader.length + payload.length + suffix.length,
  );
  assert.deepEqual(receipt, {
    bytes: payload.length,
    digests: [
      createHash('sha256').update(payload).digest('hex'),
      createHash('sha256').digest('hex'),
    ],
    order: ['field:note', 'file:document', 'file:empty'],
    note: fixture.note,
  });
  return receipt.bytes;
}

export async function verifyUpload(service, fixture) {
  const bytes =
    (await sendUpload(service, fixture, false)) + (await sendUpload(service, fixture, true));
  if (service.stats) assert.equal(service.stats().observerFailures, 0);
  return {
    completedRequests: 2,
    completedFiles: 4,
    consumedFileBytes: bytes,
    orderedParts: true,
    emptyFileVerified: true,
    fragmentedUtf8: true,
  };
}

const sampling = new WeakMap();

export function prepareUpload(service, fixture, options = {}) {
  assert.ok(service.observation);
  assert.equal(sampling.has(service), false);
  const fileBytes = options.fileBytes ?? Buffer.byteLength(fixture.marker, 'utf8') * 4096,
    policy = options.policy ?? uploadPolicy,
    iterations = options.iterations ?? 100,
    warmupIterations = options.warmupIterations ?? 20,
    requestTimeoutMs = options.requestTimeoutMs ?? 5000,
    parts = envelope(fixture);
  assert.ok(fileBytes > 65536 && fileBytes <= policy.maxFileBytes);
  assert.ok(Number.isSafeInteger(iterations) && iterations >= 10 && iterations <= 100);
  assert.ok(
    Number.isSafeInteger(warmupIterations) && warmupIterations >= 0 && warmupIterations <= 20,
  );
  assert.ok(
    Number.isSafeInteger(requestTimeoutMs) && requestTimeoutMs >= 5000 && requestTimeoutMs <= 60000,
  );
  const bodyBytes =
    parts.prefix.length +
    parts.note.length +
    parts.fileHeader.length +
    fileBytes +
    parts.suffix.length;
  assert.ok(bodyBytes <= policy.maxRequestBytes);
  const payload = createUploadSource(fixture.marker, fileBytes);
  sampling.set(service, {
    payload,
    policy,
    iterations,
    warmupIterations,
    capacity: iterations + warmupIterations,
    requestTimeoutMs,
    parts,
    fileBytes,
    bodyBytes,
    measurements: [],
    expectedReceipt: {
      bytes: fileBytes,
      digests: [payload.digest, createHash('sha256').digest('hex')],
      order: ['field:note', 'file:document', 'file:empty'],
      note: fixture.note,
    },
    before: { ...service.observation },
    uploadBefore: service.uploadStats?.(),
  });
}

/** Timing ends only after the source, response, connection and both sinks retire. */
async function sampledUpload(service) {
  const state = sampling.get(service);
  assert.ok(state && state.measurements.length < state.capacity);
  const origin = uploadOrigin(service),
    current = {
      started: performance.now(),
      firstFileByteMs: null,
      firstResponseByteMs: null,
      sourcePeakQueuedBytes: 0,
      clientPeakQueuedBytes: 0,
      sinkPeakQueuedBytes: 0,
      largestSourceChunkBytes: 0,
      largestSinkChunkBytes: 0,
      sinkChunks: 0,
      drainWaits: 0,
      drainWaitMs: 0,
      emittedBodyBytes: 0,
      closedSinks: 0,
      sourceRetired: false,
    };
  assert.equal(service.observation.current, undefined);
  service.observation.current = current;
  const { parts } = state;
  const source = Readable.from(
    (async function* () {
      try {
        for (const section of [parts.prefix, parts.note, parts.fileHeader])
          for (let offset = 0; offset < section.length; offset++)
            yield section.subarray(offset, offset + 1);
        for (const chunk of state.payload.chunks()) yield chunk;
        for (let offset = 0; offset < parts.suffix.length; offset += 7)
          yield parts.suffix.subarray(offset, offset + 7);
      } finally {
        current.sourceRetired = true;
      }
    })(),
    { objectMode: false, highWaterMark: 16384 },
  );
  let outgoing, incoming, socket;
  const sourceClosed = new Promise((resolve) => source.once('close', resolve)),
    response = new Promise((resolve, reject) => {
      outgoing = request(
        new URL('/uploads', origin),
        {
          method: 'POST',
          agent: false,
          signal: AbortSignal.timeout(state.requestTimeoutMs),
          highWaterMark: 4096,
          headers: { 'content-type': 'multipart/form-data; boundary=' + parts.boundary },
        },
        (value) => {
          incoming = value;
          const chunks = [];
          let bytes = 0;
          incoming.on('data', (chunk) => {
            current.firstResponseByteMs ??= performance.now() - current.started;
            bytes += chunk.length;
            if (bytes > 4096)
              incoming.destroy(new Error('The upload receipt exceeds its capacity'));
            else chunks.push(chunk);
          });
          incoming.once('error', reject);
          incoming.once('end', () => {
            try {
              assert.equal(incoming.statusCode, 200);
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      outgoing.once('error', reject);
    });
  // An early HTTP error is retained until the producer reaches its cleanup boundary.
  void response.catch(() => undefined);
  const requestClosed = new Promise((resolve) => outgoing.once('close', resolve));
  const socketClosed = new Promise((resolve) => {
    outgoing.once('socket', (value) => {
      socket = value;
      socket.once('close', resolve);
    });
    outgoing.once('error', () => {
      if (!socket) resolve();
    });
  });
  try {
    for await (const chunk of source) {
      current.emittedBodyBytes += chunk.length;
      current.largestSourceChunkBytes = Math.max(current.largestSourceChunkBytes, chunk.length);
      current.sourcePeakQueuedBytes = Math.max(
        current.sourcePeakQueuedBytes,
        source.readableLength,
      );
      const accepted = outgoing.write(chunk);
      current.clientPeakQueuedBytes = Math.max(
        current.clientPeakQueuedBytes,
        outgoing.writableLength,
      );
      if (!accepted) {
        const started = performance.now();
        current.drainWaits++;
        await once(outgoing, 'drain');
        current.drainWaitMs += performance.now() - started;
      }
    }
    outgoing.end();
    const receipt = await response;
    await Promise.all([sourceClosed, requestClosed, socketClosed]);
    assert.deepEqual(receipt, state.expectedReceipt);
    assert.equal(current.emittedBodyBytes, state.bodyBytes);
    assert.equal(current.sourceRetired, true);
    assert.equal(source.readableHighWaterMark, 16384);
    assert.equal(outgoing.writableHighWaterMark, 4096);
    assert.equal(source.closed, true);
    assert.equal(outgoing.writableFinished, true);
    assert.equal(socket.destroyed, true);
    assert.equal(current.closedSinks, 2);
    assert.equal(typeof current.firstFileByteMs, 'number');
    assert.equal(typeof current.firstResponseByteMs, 'number');
    assert.ok(
      current.firstFileByteMs >= 0 && current.firstResponseByteMs >= current.firstFileByteMs,
    );
    assert.ok(current.drainWaits > 0);
    assert.ok(current.largestSourceChunkBytes <= 24576);
    assert.ok(current.sourcePeakQueuedBytes <= 24576);
    assert.ok(current.clientPeakQueuedBytes <= state.policy.maxRequestBytes);
    assert.ok(current.sinkPeakQueuedBytes <= state.policy.maxFileBytes);
    const { started, ...measurement } = current;
    measurement.elapsedMs = performance.now() - started;
    measurement.fileBytes = receipt.bytes;
    measurement.fileBytesPerSecond = (receipt.bytes * 1000) / measurement.elapsedMs;
    measurement.httpBodyBytesPerSecond = (state.bodyBytes * 1000) / measurement.elapsedMs;
    measurement.digestsVerified = true;
    measurement.connectionClosed = true;
    state.measurements.push(measurement);
    return measurement;
  } finally {
    incoming?.destroy();
    outgoing.destroy();
    source.destroy();
    await Promise.allSettled([sourceClosed, requestClosed, socketClosed, response]);
    delete service.observation.current;
  }
}

export function uploadWorkload(service) {
  return { streamedMultipart: () => sampledUpload(service) };
}

export function completeUpload(service, { measure, records }) {
  if (!measure) {
    assert.equal(sampling.has(service), false);
    return { sampledRequests: 0, warmupRequests: 0, checkedRequests: 0 };
  }
  const state = sampling.get(service);
  try {
    assert.ok(state);
    assert.equal(records.length, 1);
    assert.equal(records[0].sampleCount, state.iterations);
    assert.equal(records[0].warmupIterations, state.warmupIterations);
    assert.equal(state.measurements.length, state.capacity);
    const current = service.observation,
      before = state.before;
    assert.equal(current.completedRequests - before.completedRequests, state.capacity);
    assert.equal(current.completedFiles - before.completedFiles, state.capacity * 2);
    assert.equal(current.completedParts - before.completedParts, state.capacity * 3);
    assert.equal(current.fileBytes - before.fileBytes, state.fileBytes * state.capacity);
    assert.equal(current.fieldBytes - before.fieldBytes, state.parts.note.length * state.capacity);
    const stats = service.uploadStats?.();
    if (stats) {
      assert.equal(stats.activeRequests, 0);
      assert.equal(stats.receivedRequests - state.uploadBefore.receivedRequests, state.capacity);
      assert.equal(
        stats.successfulRequests - state.uploadBefore.successfulRequests,
        state.capacity,
      );
      assert.equal(stats.rejectedRequests - state.uploadBefore.rejectedRequests, 0);
      assert.equal(
        stats.observedBytes - state.uploadBefore.observedBytes,
        state.bodyBytes * state.capacity,
      );
    }
    if (service.stats) assert.equal(service.stats().observerFailures, 0);
    return {
      sampledRequests: state.iterations,
      warmupRequests: state.warmupIterations,
      checkedRequests: state.capacity,
      independentlyConsumedFiles: state.capacity * 2,
      independentlyConsumedParts: state.capacity * 3,
      consumedFileBytes: state.fileBytes * state.capacity,
      consumedFieldBytes: state.parts.note.length * state.capacity,
      emittedHttpBodyBytes: state.bodyBytes * state.capacity,
      frameworkObservedHttpBodyBytes: stats
        ? stats.observedBytes - state.uploadBefore.observedBytes
        : null,
      observedDrainWaits: state.measurements.reduce((sum, item) => sum + item.drainWaits, 0),
      opaqueParserAndKernelBufferBytes: null,
      measurements: state.measurements,
    };
  } finally {
    sampling.delete(service);
  }
}
