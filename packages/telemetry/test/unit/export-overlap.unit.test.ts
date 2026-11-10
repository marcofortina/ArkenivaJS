// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { KitError } from '@arkenivajs/core';
import { createTelemetry } from '@arkenivajs/telemetry';

async function receiver(holdFirst: boolean, responseDelayMs = 0) {
  let release!: () => void, arrived!: () => void;
  const held = new Promise<void>((done) => {
      release = done;
    }),
    first = new Promise<void>((done) => {
      arrived = done;
    }),
    names: string[] = [],
    identifiers = new Set<string>();
  let active = 0,
    maximumActive = 0,
    requests = 0;
  const server = createServer((request, response) => {
    active++;
    maximumActive = Math.max(maximumActive, active);
    response.once('finish', () => {
      active--;
    });
    void (async () => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      for await (const chunk of request) {
        bytes += (chunk as Buffer).length;
        assert.ok(bytes <= 1048576);
        chunks.push(chunk as Buffer);
      }
      assert.equal(request.url, '/v1/traces');
      const body = JSON.parse(Buffer.concat(chunks).toString()) as {
        resourceSpans: { scopeSpans: { spans: { name: string; spanId: string }[] }[] }[];
      };
      for (const resource of body.resourceSpans)
        for (const scope of resource.scopeSpans)
          for (const span of scope.spans) {
            names.push(span.name);
            identifiers.add(span.spanId);
          }
      requests++;
      if (requests === 1) {
        arrived();
        if (holdFirst) await held;
      }
      if (responseDelayMs) await delay(responseDelayMs);
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
    })().catch(() => {
      response.writeHead(500).end();
    });
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return {
    endpoint: 'http://127.0.0.1:' + address.port,
    names,
    identifiers,
    first,
    release,
    requests: () => requests,
    maximumActive: () => maximumActive,
    async close() {
      release();
      server.closeAllConnections();
      await new Promise<void>((done) => server.close(() => done()));
    },
  };
}

for (const operation of ['flush', 'close', 'deadline'] as const)
  test(
    'Actual SDK ' + operation + ' preserves a queued span during a healthy in-flight export',
    { timeout: 10000 },
    async () => {
      const target = await receiver(true),
        telemetry = createTelemetry({
          service: { name: 'telemetry-overlap', version: '1.0.0', environment: 'test' },
          endpoint: target.endpoint,
          allowInsecureLoopback: true,
          mode: 'detailed',
          exportIntervalMs: 1000,
          exportTimeoutMs: 1000,
        });
      try {
        await telemetry.withSpan('overlap.first', () => {});
        await Promise.race([
          target.first,
          delay(4000, undefined, { ref: false }).then(() => {
            throw new Error('The owned export did not arrive');
          }),
        ]);
        await telemetry.withSpan('overlap.second', () => {});
        const completed = (
          operation === 'close'
            ? telemetry.close({ timeoutMs: 3000 })
            : telemetry.flush({ timeoutMs: operation === 'deadline' ? 20 : 3000 })
        ).then(
          () => undefined,
          (error: unknown) => error,
        );
        await delay(50);
        target.release();
        const outcome = await completed;
        if (operation === 'deadline') {
          assert.ok(outcome instanceof KitError && outcome.code === 'EK_TIMEOUT');
          await telemetry.flush({ timeoutMs: 3000 });
        } else assert.equal(outcome, undefined);
        assert.deepEqual(target.names.sort(), ['overlap.first', 'overlap.second']);
        assert.equal(target.identifiers.size, 2);
        assert.equal(target.requests(), 2);
        assert.equal(target.maximumActive(), 1);
        assert.equal(telemetry.stats().spansStarted, 2);
        assert.equal(telemetry.stats().spansEnded, 2);
        assert.equal(telemetry.stats().pendingSpans, 0);
        assert.equal(telemetry.stats().droppedSpans, 0);
        assert.equal(telemetry.stats().exportFailures, 0);
      } finally {
        target.release();
        try {
          await telemetry.close();
        } finally {
          await target.close();
        }
      }
    },
  );

test(
  'Actual SDK flush serializes all accepted batches within the existing span capacity',
  { timeout: 10000 },
  async () => {
    const target = await receiver(false),
      telemetry = createTelemetry({
        service: { name: 'telemetry-batches', version: '1.0.0', environment: 'test' },
        endpoint: target.endpoint,
        allowInsecureLoopback: true,
        mode: 'detailed',
        spanQueueCapacity: 2048,
        exportIntervalMs: 60000,
        exportTimeoutMs: 1000,
      });
    try {
      for (let index = 0; index < 1025; index++)
        await telemetry.withSpan('overlap.burst', () => {});
      await telemetry.flush({ timeoutMs: 3000 });
      assert.equal(target.names.length, 1025);
      assert.equal(target.identifiers.size, 1025);
      assert.equal(target.requests(), 3);
      assert.equal(target.maximumActive(), 1);
      assert.equal(telemetry.stats().spansStarted, 1025);
      assert.equal(telemetry.stats().spansEnded, 1025);
      assert.equal(telemetry.stats().pendingSpans, 0);
      assert.equal(telemetry.stats().droppedSpans, 0);
      assert.equal(telemetry.stats().exportFailures, 0);
    } finally {
      try {
        await telemetry.close();
      } finally {
        await target.close();
      }
    }
  },
);

test(
  'Expired queued trace batches report failure and never start a later export',
  { timeout: 10000 },
  async () => {
    const target = await receiver(false, 600),
      telemetry = createTelemetry({
        service: { name: 'telemetry-queue-deadline', version: '1.0.0', environment: 'test' },
        endpoint: target.endpoint,
        allowInsecureLoopback: true,
        mode: 'detailed',
        spanQueueCapacity: 2048,
        exportIntervalMs: 60000,
        exportTimeoutMs: 1000,
      });
    let closed = false;
    try {
      for (let index = 0; index < 1536; index++)
        await telemetry.withSpan('overlap.expired', () => {});
      await assert.rejects(
        telemetry.flush({ timeoutMs: 3000 }),
        (error: unknown) =>
          error instanceof KitError &&
          ['EK_TIMEOUT', 'EK_BACKEND_UNAVAILABLE'].includes(error.code),
      );
      const shutdownError = await telemetry.close({ timeoutMs: 3000 }).then(
        () => undefined,
        (error: unknown) => error,
      );
      closed = true;
      if (shutdownError !== undefined)
        assert.ok(
          shutdownError instanceof KitError && shutdownError.code === 'EK_BACKEND_UNAVAILABLE',
        );
      assert.equal(target.requests(), 2);
      assert.equal(target.names.length, 1024);
      assert.equal(target.identifiers.size, 1024);
      assert.equal(target.maximumActive(), 1);
      assert.equal(telemetry.stats().pendingSpans, 0);
      assert.equal(telemetry.stats().droppedSpans, 0);
      assert.ok(telemetry.stats().exportFailures >= 1);
    } finally {
      try {
        if (!closed) await telemetry.close();
      } finally {
        await target.close();
      }
    }
  },
);
