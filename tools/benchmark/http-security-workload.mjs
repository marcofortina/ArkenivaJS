// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { request } from 'node:http';
import Fastify from 'fastify';
import helmet from '@fastify/helmet';

const checkedHandlers = new WeakMap();
function headerCounter(fixture) {
  if (!fixture.checkedWindow) return () => {};
  assert.ok(
    Number.isSafeInteger(fixture.maxHeaderRequests) &&
      fixture.maxHeaderRequests >= 1 &&
      fixture.maxHeaderRequests <= 4801,
  );
  const maximum = fixture.maxHeaderRequests,
    counts = { successHandlers: 0, failureHandlers: 0, rejectedRequests: 0 };
  checkedHandlers.set(fixture, counts);
  return (kind) => {
    const key = kind === 'success' ? 'successHandlers' : 'failureHandlers',
      limit = kind === 'success' ? maximum : 1;
    if (counts[key] >= limit) {
      counts.rejectedRequests++;
      throw new Error('The owned header handler capacity is exceeded');
    }
    counts[key]++;
  };
}

export function headerSourceObservations(fixture) {
  const observed = checkedHandlers.get(fixture);
  assert.ok(observed, 'Checked header handlers must be configured before observation');
  return { ...observed };
}

export function closeHeaderObservations(fixture) {
  checkedHandlers.delete(fixture);
}

export const headerPolicy = Object.freeze({
  contentSecurityPolicy: Object.freeze({
    'default-src': Object.freeze(["'self'"]),
    'object-src': Object.freeze(["'none'"]),
    'base-uri': Object.freeze(["'none'"]),
  }),
  hstsMaxAgeSeconds: 31536000,
  csrfEnabled: false,
  frameAncestors: Object.freeze(["'none'"]),
});

/** Fail-closed test dependencies are never used to authorize or persist a CSRF operation. */
export function headerSettings() {
  const key = randomBytes(32);
  const unavailable = async () => {
    throw new Error('CSRF dependencies are outside the header-only comparison');
  };
  const digest = async (domain, parts) =>
    createHmac('sha256', key)
      .update(JSON.stringify([domain, ...parts]))
      .digest('hex');
  return {
    settings: {
      policy: headerPolicy,
      csrfKeyRef: 'fixture://header-comparison',
      csrfStore: {
        securityLevel: 'test-only',
        operationTimeoutMs: 1000,
        store: Object.fromEntries(
          [
            'read',
            'claimOnce',
            'compareAndSet',
            'atomicBatch',
            'listByOwner',
            'bumpOwnerEpoch',
            'currentOwnerEpoch',
          ].map((name) => [name, unavailable]),
        ),
      },
      csrfHmac: {
        usage: 'test-only',
        algorithm: 'HMAC-SHA256',
        digest,
        async verify(domain, parts, expected) {
          const actual = Buffer.from(await digest(domain, parts));
          const candidate = Buffer.from(expected);
          return actual.length === candidate.length && timingSafeEqual(actual, candidate);
        },
      },
      authority: { usage: 'test-only', require: unavailable },
    },
    close: () => key.fill(0),
  };
}

export const responseSchema = {
  type: 'object',
  properties: { value: { type: 'string' } },
  required: ['value'],
  additionalProperties: false,
};

export function configureHeaders(app, fixture) {
  const count = headerCounter(fixture);
  app.api.get('/headers', {
    schema: { response: responseSchema },
    auth: { required: false },
    handler: () => {
      count('success');
      return { value: fixture.marker };
    },
  });
  app.api.get('/failure', {
    schema: { response: responseSchema },
    auth: { required: false },
    handler() {
      count('failure');
      throw new Error('The owned header comparison route failed');
    },
  });
}

/** Use native Helmet at response time, matching the wrapper's actual middleware phase. */
export async function nativeHeaders(fixture) {
  const count = headerCounter(fixture);
  const server = Fastify({ logger: false });
  server.register(helmet, { global: false });
  server.addHook('onSend', async (_request, reply, payload) => {
    await reply.helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          ...headerPolicy.contentSecurityPolicy,
          'frame-ancestors': [...headerPolicy.frameAncestors],
        },
      },
      hsts: { maxAge: headerPolicy.hstsMaxAgeSeconds, includeSubDomains: false, preload: false },
      referrerPolicy: { policy: 'no-referrer' },
      xContentTypeOptions: true,
      xFrameOptions: false,
    });
    return payload;
  });
  server.get('/headers', { schema: { response: { 200: responseSchema } } }, async () => {
    count('success');
    return { value: fixture.marker };
  });
  server.get('/failure', async () => {
    count('failure');
    throw new Error('The owned header comparison route failed');
  });
  try {
    await server.listen({ host: '127.0.0.1', port: 0 });
  } catch (error) {
    await server.close();
    throw error;
  }
  return {
    address: () => 'http://127.0.0.1:' + server.server.address().port,
    close: () => server.close(),
  };
}

export function headerExchange(service, path, { awaitSocketClose = false } = {}) {
  assert.equal(typeof awaitSocketClose, 'boolean');
  const url = new URL(service.address());
  assert.equal(url.hostname, '127.0.0.1');
  assert.equal(url.protocol, 'http:');
  assert.ok(url.port.length > 0 && Number(url.port) >= 1);
  assert.ok(!url.username && !url.password && !url.search && !url.hash);
  assert.equal(url.pathname, '/');
  assert.ok(['/headers', '/missing', '/failure'].includes(path));
  return new Promise((resolve, reject) => {
    let closed = Promise.resolve();
    const outgoing = request(
      new URL(path, url),
      { agent: false, signal: AbortSignal.timeout(2000) },
      (response) => {
        let body = '';
        response.on('data', (chunk) => {
          body += chunk.toString('utf8');
          if (Buffer.byteLength(body) > 8192)
            response.destroy(new Error('The header response exceeds its capacity'));
        });
        response.once('error', reject);
        response.once('aborted', () =>
          reject(new Error('The owned header response was incomplete')),
        );
        response.once('end', () => {
          void (async () => {
            if (awaitSocketClose) {
              outgoing.destroy();
              await closed;
            }
            resolve({ status: response.statusCode, headers: response.headers, body });
          })().catch(reject);
        });
      },
    );
    outgoing.once('error', reject);
    if (awaitSocketClose)
      outgoing.once('socket', (socket) => {
        closed = new Promise((done) => {
          if (socket.closed) done();
          else socket.once('close', done);
        });
      });
    outgoing.end();
  });
}

export function verifyHeaderResponse(result, fixture, status = 200) {
  assert.equal(result.status, status);
  assert.equal(
    result.headers['content-security-policy'],
    "default-src 'self';object-src 'none';base-uri 'none';frame-ancestors 'none'",
  );
  assert.equal(result.headers['strict-transport-security'], 'max-age=31536000');
  assert.equal(result.headers['x-content-type-options'], 'nosniff');
  assert.equal(result.headers['referrer-policy'], 'no-referrer');
  assert.equal(result.headers['content-security-policy-report-only'], undefined);
  if (status === 200) assert.deepEqual(JSON.parse(result.body), { value: fixture.marker });
}

export async function verifyHeaders(service, fixture) {
  for (const [path, status] of [
    ['/headers', 200],
    ['/missing', 404],
    ['/failure', 500],
  ])
    verifyHeaderResponse(await headerExchange(service, path), fixture, status);
  if (service.stats) assert.equal(service.stats().observerFailures, 0);
  return { actualResponses: 3, successAndErrorHeaders: true, csrfMeasured: false };
}

export function headerWorkload(service) {
  return { headers: () => headerExchange(service, '/headers') };
}
