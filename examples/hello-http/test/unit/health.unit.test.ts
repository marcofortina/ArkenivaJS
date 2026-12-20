// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { chmod, mkdtemp, readFile, rm } from 'node:fs/promises';
import { get as httpGet } from 'node:http';
import { get as httpsGet } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import type { ManagedApiServer } from '@arkenivajs/api';
import type { HttpServerOptions } from '@arkenivajs/core';
import { createHealthApplication } from '../../src/health.js';

const execute = promisify(execFile);
const loopback = { host: '127.0.0.1', port: 0 };

/** The client trusts only the ephemeral certificate when the test supplies it. */
function readHealth(origin: string, ca?: Buffer) {
  return new Promise<{ status: number | undefined; body: string }>((resolve, reject) => {
    const get = origin.startsWith('https:') ? httpsGet : httpGet;
    const req = get(origin + '/health', { agent: false, ...(ca ? { ca } : {}) }, (reply) => {
      let body = '';
      reply.setEncoding('utf8');
      reply.on('data', (chunk) => {
        body += chunk;
      });
      reply.once('error', reject);
      reply.once('end', () => resolve({ status: reply.statusCode, body }));
    });
    req.once('error', reject);
    req.setTimeout(5000, () => req.destroy(new Error('Health request timed out')));
  });
}

async function exercise(http: HttpServerOptions, ca?: Buffer) {
  const app = await createHealthApplication(http, 'test');
  const api = app.api as ManagedApiServer;
  const server = api.native().server;
  const events = new EventEmitter();
  // Synchronize with the handler before disconnecting so the abort is observable.
  app.api.get('/wait', {
    auth: { required: false },
    schema: { response: { type: 'object', additionalProperties: false } },
    handler: async ({ signal }) => {
      const disconnected = once(signal, 'abort');
      events.emit('entered');
      await disconnected;
      events.emit('aborted');
      return {};
    },
  });
  try {
    await app.start();
    const origin = api.address();
    assert.ok(origin);
    assert.equal(new URL(origin).protocol, ca ? 'https:' : 'http:');
    const paths = app.api.openApiDocument().paths;
    assert.ok(paths && typeof paths === 'object' && '/health' in paths);
    if (ca) await assert.rejects(readHealth(origin), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
    const result = await readHealth(origin, ca);
    assert.deepEqual(result, { status: 200, body: '{"ok":true}' });
    const get = ca ? httpsGet : httpGet;
    const pending = get(origin + '/wait', { agent: false, ...(ca ? { ca } : {}) });
    const timeout = AbortSignal.timeout(5000);
    pending.once('error', (error) => {
      if (events.listenerCount('entered')) events.emit('error', error);
    });
    try {
      await once(events, 'entered', { signal: timeout });
      const aborted = once(events, 'aborted', { signal: timeout });
      pending.destroy();
      await aborted;
    } finally {
      pending.destroy();
    }
    return result;
  } finally {
    await app.stop();
    assert.equal(app.state, 'CLOSED');
    assert.equal(server.listening, false);
  }
}

test(
  'The health guide preserves HTTP behavior over trusted HTTPS and fails closed on a wrong key',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-health-'));
    try {
      const certificateFile = join(directory, 'cert.pem');
      const privateKeyFile = join(directory, 'key.pem');
      const wrongKey = join(directory, 'other.pem');
      await execute(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'ec',
          '-pkeyopt',
          'ec_paramgen_curve:P-256',
          '-nodes',
          '-sha256',
          '-days',
          '1',
          '-subj',
          '/CN=localhost',
          '-addext',
          'subjectAltName=DNS:localhost,IP:127.0.0.1',
          '-keyout',
          privateKeyFile,
          '-out',
          certificateFile,
        ],
        { timeout: 10000 },
      );
      await execute(
        'openssl',
        ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', wrongKey],
        { timeout: 10000 },
      );
      for (const file of [privateKeyFile, wrongKey]) await chmod(file, 0o600);
      const tls = { certificateFile, privateKeyFile, minVersion: 'TLSv1.2' as const };
      const plain = await exercise(loopback);
      const secure = await exercise(
        { ...loopback, protocol: 'https', tls },
        await readFile(certificateFile),
      );
      assert.deepEqual(secure, plain);
      const broken = await createHealthApplication(
        { ...loopback, protocol: 'https', tls: { ...tls, privateKeyFile: wrongKey } },
        'test',
      );
      try {
        await assert.rejects(broken.start(), { code: 'EK_HTTP_TLS_CERT' });
        assert.equal(broken.state, 'CLOSED');
      } finally {
        await broken.stop();
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
