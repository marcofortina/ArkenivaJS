// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:http';

/** Preserve bounded rejection categories without retaining export bodies or errors. */
export function createPureCollector(privacyValues) {
  assert.ok(
    Array.isArray(privacyValues) &&
      privacyValues.every((value) => typeof value === 'string' && value.length > 0),
  );
  const privateValues = [...privacyValues],
    rejectionStages = {
      path: 0,
      method: 0,
      'body-read': 0,
      'request-capacity': 0,
      'aggregate-capacity': 0,
      json: 0,
      privacy: 0,
      response: 0,
    };
  let receivedBodies = 0,
    totalBytes = 0,
    rejectedExports = 0;
  const server = createServer((request, response) => {
    let stage = 'path';
    void (async () => {
      assert.ok(['/v1/metrics', '/v1/traces'].includes(request.url));
      stage = 'method';
      assert.equal(request.method, 'POST');
      const chunks = [];
      let bytes = 0;
      stage = 'body-read';
      for await (const chunk of request) {
        bytes += chunk.length;
        totalBytes += chunk.length;
        stage = 'request-capacity';
        assert.ok(bytes <= 1048576, 'The owned collector capacity is exceeded');
        stage = 'aggregate-capacity';
        assert.ok(totalBytes <= 4194304, 'The owned collector capacity is exceeded');
        chunks.push(chunk);
        stage = 'body-read';
      }
      stage = 'json';
      const encoded = JSON.stringify(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      stage = 'privacy';
      for (const value of privateValues)
        assert.equal(encoded.includes(value), false, 'Input data reached telemetry');
      receivedBodies++;
      stage = 'response';
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
    })().catch(() => {
      rejectedExports++;
      rejectionStages[stage]++;
      if (response.headersSent) response.destroy();
      else response.writeHead(500).end();
    });
  });
  // The owner closes sockets; idle expiry must not race SDK trace batches.
  server.keepAliveTimeout = 0;
  return {
    server,
    snapshot: () =>
      Object.freeze({
        receivedBodies,
        totalBytes,
        rejectedExports,
        rejectionStages: Object.freeze({ ...rejectionStages }),
      }),
  };
}
