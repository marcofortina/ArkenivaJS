// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { createTelemetry } from '@arkenivajs/telemetry';
import { csrfRejections } from '../csrf-policy.mjs';

test('Actual SDK rejection counter exports reconcile repeated flushes without duplicated cumulative counts', async () => {
  const bodies = [],
    tasks = new Set();
  const collector = createServer((request, response) => {
    const task = (async () => {
      let size = 0;
      const chunks = [];
      for await (const chunk of request) {
        size += chunk.length;
        assert.ok(size <= 1048576);
        chunks.push(chunk);
      }
      bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
    })()
      .catch(() => response.writeHead(500).end())
      .finally(() => tasks.delete(task));
    tasks.add(task);
  });
  await new Promise((done) => collector.listen(0, '127.0.0.1', done));
  const telemetry = createTelemetry({
    service: { name: 'csrf-export-control', version: '1.0.0', environment: 'test' },
    mode: 'standard',
    samplingRatio: 0.1,
    endpoint: 'http://127.0.0.1:' + collector.address().port,
    allowInsecureLoopback: true,
    exportIntervalMs: 60000,
    exportTimeoutMs: 1000,
  });
  try {
    const labels = { 'security.http.operation': 'verify', 'security.http.outcome': 'error' };
    telemetry.addCounter('security.http.csrf.rejections', 3, labels);
    await telemetry.flush();
    telemetry.addCounter('security.http.csrf.rejections', 4, labels);
    await telemetry.flush();
    await Promise.all([...tasks]);
    assert.ok(bodies.some((body) => body.resourceMetrics));
    assert.equal(csrfRejections(bodies), 7);
    assert.equal(telemetry.stats().droppedMetrics, 0);
    assert.equal(telemetry.stats().exportFailures, 0);
  } finally {
    await telemetry.close();
    collector.closeAllConnections();
    await new Promise((done) => collector.close(done));
  }
});
