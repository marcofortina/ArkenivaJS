// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createTelemetry } from '@arkenivajs/telemetry';
import { createApiKeyReceiver } from '../apikey.mjs';

test(
  'API key exports retain the same SDK connection across gaps between sampled traces',
  { timeout: 15000 },
  async () => {
    const capture = { requests: 0, bytes: 0, repeatedBodies: 0, digests: new Set(), bodies: [] },
      receiver = createApiKeyReceiver(() => capture),
      sockets = [];
    receiver.on('connection', (socket) => sockets.push(socket));
    receiver.listen(0, '127.0.0.1');
    await once(receiver, 'listening');
    let telemetry;
    try {
      telemetry = createTelemetry({
        service: { name: 'apikey-benchmark', version: '1.0.0', environment: 'test' },
        mode: 'standard',
        samplingRatio: 1,
        endpoint: 'http://127.0.0.1:' + receiver.address().port,
        allowInsecureLoopback: true,
        exportIntervalMs: 1000,
        exportTimeoutMs: 1000,
      });
      await telemetry.withSpan('apikey.verify', () => {});
      await telemetry.flush();
      assert.equal(capture.requests, 1);
      // Cross the default five-second idle timer and the extra one-second buffer.
      await delay(6200);
      await telemetry.withSpan('apikey.verify', () => {});
      await telemetry.flush();
      assert.equal(telemetry.stats().exportFailures, 0);
      assert.equal(capture.requests, 2);
      assert.ok(capture.bodies.every((body) => body.resourceSpans));
      assert.equal(sockets.length, 1);
      const closed = once(sockets[0], 'close');
      receiver.closeAllConnections();
      await closed;
      assert.ok(sockets[0].destroyed);
    } finally {
      receiver.closeAllConnections();
      await new Promise((resolve) => receiver.close(resolve));
      await telemetry?.close();
    }
  },
);
