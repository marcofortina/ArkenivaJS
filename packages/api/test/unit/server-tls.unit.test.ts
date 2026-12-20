// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes, X509Certificate, createPrivateKey } from 'node:crypto';
import { once } from 'node:events';
import { connect as connectHttp2, type ClientHttp2Session } from 'node:http2';
import { setTimeout as delay } from 'node:timers/promises';
import { mkdtemp, chmod, writeFile, readFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, request, type ServerOptions } from 'node:https';
import {
  KitError,
  COMPONENTS,
  createApplication,
  type ServerTlsFiles,
  type HttpServerOptions,
  type Plugin,
  type Telemetry,
} from '@arkenivajs/core';
import { createApi, apiPlugin, type ApiOptions, type ManagedApiServer } from '@arkenivajs/api';
import type { FastifyInstance, RawServerBase } from 'fastify';
import websocket from '@fastify/websocket';
// Exercise the owned build artifact without adding a public export for the private adapter.
const { validateServerTlsFiles, withServerTls } = (await import(
  new URL('../../../dist/server-tls.js', import.meta.url).href
)) as typeof import('../../dist/server-tls.js');

const execute = promisify(execFile);
let directory: string,
  cert: string,
  key: string,
  otherCert: string,
  otherKey: string,
  encryptedKey: string;
const passphrase = randomBytes(32).toString('base64url');
const code = (expected: string) => (error: unknown) =>
  error instanceof KitError && error.code === expected;
const files = (): ServerTlsFiles => ({ certificateFile: cert, privateKeyFile: key });

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'arkenivajs-server-tls-'));
  await chmod(directory, 0o700);
  for (const prefix of ['server', 'other']) {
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
        '-days',
        '1',
        '-subj',
        '/CN=localhost',
        '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1',
        '-keyout',
        join(directory, prefix + '.key'),
        '-out',
        join(directory, prefix + '.pem'),
      ],
      { timeout: 10000 },
    );
    await chmod(join(directory, prefix + '.key'), 0o600);
  }
  cert = join(directory, 'server.pem');
  key = join(directory, 'server.key');
  otherCert = join(directory, 'other.pem');
  otherKey = join(directory, 'other.key');
  encryptedKey = join(directory, 'encrypted.key');
  await execute(
    'openssl',
    [
      'pkey',
      '-in',
      key,
      '-aes256',
      '-passout',
      'env:ARKENIVA_TLS_FIXTURE_PASSPHRASE',
      '-out',
      encryptedKey,
    ],
    { timeout: 10000, env: { ...process.env, ARKENIVA_TLS_FIXTURE_PASSPHRASE: passphrase } },
  );
  await chmod(encryptedKey, 0o600);
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

async function exchange(options: ServerOptions, client: ServerOptions = {}) {
  let calls = 0;
  const server = createServer(options, (_req, reply) => {
    calls++;
    reply.end('secured');
  });
  server.on('tlsClientError', () => undefined);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const value = await new Promise<string>((resolve, reject) => {
      const outgoing = request(
        { hostname: '127.0.0.1', port: address.port, method: 'GET', ...client },
        (incoming) => {
          const bytes: Buffer[] = [];
          incoming.on('data', (part: Buffer) => bytes.push(part));
          incoming.once('end', () => resolve(Buffer.concat(bytes).toString()));
          incoming.once('error', reject);
        },
      );
      outgoing.setTimeout(2000, () => outgoing.destroy(new Error('TLS fixture timeout')));
      outgoing.once('error', reject);
      outgoing.end();
    });
    return { value, calls };
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('TLS file policy snapshots only explicit absolute references and rejects unsafe configuration before file access', () => {
  const input = { ...files(), minVersion: 'TLSv1.3' as const },
    captured = validateServerTlsFiles(input);
  input.certificateFile = '/changed';
  assert.equal(captured.certificateFile, cert);
  assert.equal(Object.isFrozen(captured), true);
  let invoked = false;
  const accessor = {
    ...files(),
    get caFile() {
      invoked = true;
      return cert;
    },
  };
  for (const value of [
    null,
    [],
    {},
    { ...files(), key: 'unexpected' },
    { ...files(), certificateFile: 'relative.pem' },
    { ...files(), privateKeyFile: '/tmp/null\0key' },
    { ...files(), caFile: null },
    { ...files(), minVersion: 'TLSv1.1' },
    { ...files(), clientCertificate: 'optional' },
    { ...files(), clientCertificate: 'required' },
    { ...files(), privateKeyPassphraseEnv: 'unsafe-name' },
    accessor,
  ])
    assert.throws(
      () => validateServerTlsFiles(value as ServerTlsFiles),
      code('EK_HTTP_TLS_CONFIG'),
    );
  assert.equal(invoked, false);
});

test('Bounded TLS files create a real trusted HTTPS context and clear temporary buffers after construction', async () => {
  let temporary: Buffer | undefined;
  const ca = await readFile(cert);
  const native = await withServerTls(files(), (options) => {
    temporary = options.key as Buffer;
    assert.equal(options.minVersion, 'TLSv1.2');
    assert.equal(options.requestCert, false);
    assert.equal(options.rejectUnauthorized, true);
    return createServer(options, (_req, reply) => reply.end('secured'));
  });
  assert.ok(temporary);
  assert.equal(
    temporary.every((byte) => byte === 0),
    true,
  );
  try {
    await new Promise<void>((resolve) => native.listen(0, '127.0.0.1', resolve));
    const address = native.address();
    assert.ok(address && typeof address === 'object');
    const result = await new Promise<string>((resolve, reject) => {
      const outgoing = request({ hostname: '127.0.0.1', port: address.port, ca }, (reply) => {
        const parts: Buffer[] = [];
        reply.on('data', (part: Buffer) => parts.push(part));
        reply.once('end', () => resolve(Buffer.concat(parts).toString()));
      });
      outgoing.once('error', reject);
      outgoing.end();
    });
    assert.equal(result, 'secured');
  } finally {
    native.closeAllConnections();
    await new Promise<void>((resolve) => native.close(() => resolve()));
  }
});

test('Required client certificates reject absent/untrusted clients and permit a trusted mutual handshake', async () => {
  const ca = await readFile(cert);
  for (const client of [
    { ca },
    { ca, cert: await readFile(otherCert), key: await readFile(otherKey) },
  ]) {
    await assert.rejects(
      withServerTls({ ...files(), caFile: cert, clientCertificate: 'required' }, (options) =>
        exchange(options, client),
      ),
    );
  }
  const clientKey = await readFile(key);
  try {
    const result = await withServerTls(
      { ...files(), caFile: cert, clientCertificate: 'required', minVersion: 'TLSv1.3' },
      (options) => exchange(options, { ca, cert: ca, key: clientKey }),
    );
    assert.deepEqual(result, { value: 'secured', calls: 1 });
  } finally {
    clientKey.fill(0);
  }
});

test('Missing, oversized, malformed, mixed, and mismatched key/certificate material never reaches the consumer', async () => {
  const malformed = join(directory, 'malformed.pem'),
    oversized = join(directory, 'oversized.pem'),
    mixed = join(directory, 'mixed.pem');
  await writeFile(malformed, 'not a certificate');
  await writeFile(oversized, Buffer.alloc(1048577));
  await writeFile(
    mixed,
    Buffer.concat([await readFile(cert), Buffer.from('\nunexpected trailing content')]),
  );
  const variants: ServerTlsFiles[] = [
    { ...files(), certificateFile: join(directory, 'missing.pem') },
    { ...files(), certificateFile: directory },
    { ...files(), certificateFile: malformed },
    { ...files(), certificateFile: oversized },
    { ...files(), certificateFile: mixed },
    { ...files(), privateKeyFile: malformed },
    { ...files(), privateKeyFile: otherKey },
    { ...files(), caFile: malformed },
  ];
  for (const value of variants) {
    let consumed = false;
    await assert.rejects(
      withServerTls(value, () => {
        consumed = true;
      }),
      (error) => {
        assert.equal(code('EK_HTTP_TLS_CERT')(error), true);
        assert.equal(JSON.stringify(error).includes(directory), false);
        assert.equal(JSON.stringify(error).includes('CERTIFICATE'), false);
        return true;
      },
    );
    assert.equal(consumed, false);
  }
});

test('Encrypted keys resolve only an explicit environment name and fail closed for missing/wrong passphrases', async () => {
  const name = 'ARKENIVA_SERVER_TLS_TEST_PASSPHRASE',
    previous = process.env[name];
  try {
    delete process.env[name];
    for (const value of [undefined, 'incorrect', passphrase]) {
      if (value !== undefined) process.env[name] = value;
      const operation = withServerTls(
        { ...files(), privateKeyFile: encryptedKey, privateKeyPassphraseEnv: name },
        () => 'loaded',
      );
      if (value === passphrase) assert.equal(await operation, 'loaded');
      else
        await assert.rejects(operation, (error) => {
          assert.equal(code('EK_HTTP_TLS_CERT')(error), true);
          assert.equal(JSON.stringify(error).includes(passphrase), false);
          return true;
        });
    }
    await assert.rejects(
      withServerTls({ ...files(), privateKeyFile: encryptedKey }, () => 'loaded'),
      code('EK_HTTP_TLS_CERT'),
    );
  } finally {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
  }
});

test('Mounted secret symlinks resolve explicitly; failed consumers still clear all temporary material', async () => {
  const linked = join(directory, 'mounted-key');
  await symlink(key, linked);
  let retained: Buffer | undefined;
  await assert.rejects(
    withServerTls({ ...files(), privateKeyFile: linked }, (options) => {
      retained = options.key as Buffer;
      throw new Error('Owned native-context construction failed');
    }),
    code('EK_HTTP_TLS_CERT'),
  );
  assert.ok(retained);
  assert.equal(
    retained.every((byte) => byte === 0),
    true,
  );
});

test('Expired certificates and excessive chains fail before context construction', async () => {
  const expired = join(directory, 'expired.pem');
  await Promise.all([
    writeFile(join(directory, 'expired.index'), '', { mode: 0o600 }),
    writeFile(join(directory, 'expired.serial'), '01\n', { mode: 0o600 }),
    writeFile(
      join(directory, 'expired.cnf'),
      '[ca]\ndefault_ca=fixture\n[fixture]\ndatabase=expired.index\n' +
        'new_certs_dir=.\nserial=expired.serial\ncertificate=server.pem\n' +
        'private_key=server.key\ndefault_md=sha256\npolicy=subject\n' +
        'x509_extensions=leaf\n[subject]\ncommonName=supplied\n[leaf]\n' +
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
        'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n',
      { mode: 0o600 },
    ),
  ]);
  const options = { cwd: directory, timeout: 10000 };
  await execute(
    'openssl',
    ['req', '-new', '-key', 'server.key', '-subj', '/CN=localhost', '-out', 'expired.csr'],
    options,
  );
  await execute(
    'openssl',
    [
      'ca',
      '-batch',
      '-selfsign',
      '-notext',
      '-config',
      'expired.cnf',
      '-in',
      'expired.csr',
      '-startdate',
      '20200101000000Z',
      '-enddate',
      '20200102000000Z',
      '-out',
      'expired.pem',
    ],
    options,
  );
  const expiredCertificate = new X509Certificate(await readFile(expired));
  assert.equal(Date.parse(expiredCertificate.validFrom), Date.UTC(2020, 0, 1));
  assert.equal(Date.parse(expiredCertificate.validTo), Date.UTC(2020, 0, 2));
  assert.ok(Date.parse(expiredCertificate.validFrom) < Date.parse(expiredCertificate.validTo));
  assert.ok(Date.parse(expiredCertificate.validTo) < Date.now());
  assert.equal(expiredCertificate.checkHost('localhost'), 'localhost');
  assert.equal(expiredCertificate.checkIP('127.0.0.1'), '127.0.0.1');
  assert.equal(expiredCertificate.checkPrivateKey(createPrivateKey(await readFile(key))), true);
  const excessive = join(directory, 'excessive.pem'),
    empty = join(directory, 'empty.pem');
  await writeFile(excessive, (await readFile(cert, 'utf8')).repeat(33));
  await writeFile(empty, '');
  for (const certificateFile of [expired, excessive, empty]) {
    let invoked = false;
    await assert.rejects(
      withServerTls({ ...files(), certificateFile }, () => {
        invoked = true;
      }),
      code('EK_HTTP_TLS_CERT'),
    );
    assert.equal(invoked, false);
  }
});

test(
  'Linux named pipes are rejected without waiting for a writer',
  { skip: process.platform !== 'linux' ? 'The named-pipe fixture requires Linux' : false },
  async () => {
    const pipe = join(directory, 'untrusted-pipe');
    await execute('mkfifo', ['-m', '600', pipe], { timeout: 5000 });
    await assert.rejects(
      withServerTls({ ...files(), privateKeyFile: pipe }, () => 'unexpected'),
      code('EK_HTTP_TLS_CERT'),
    );
  },
);

const service = { name: 'tls-application', version: '1.0.0', environment: 'test' as const };
function logging(): Plugin {
  const logger = {
    trace() {},
    debug() {},
    info() {},
    warn() {},
    error() {},
    fatal() {},
    child() {
      return this;
    },
    setLevel() {},
    async flush() {},
  };
  return {
    id: 'logging',
    version: '1.0.0',
    capabilities: new Set(['logger']),
    init(context) {
      context.provide(COMPONENTS.logger, logger);
    },
    close() {},
  };
}
async function get(origin: string, ca?: Buffer, path = '/', client: ServerOptions = {}) {
  return await new Promise<{ status: number; body: string }>((resolve, reject) => {
    const outgoing = request(
      new URL(path, origin),
      { ...(ca === undefined ? {} : { ca }), ...client },
      (reply) => {
        const parts: Buffer[] = [];
        reply.on('data', (part: Buffer) => parts.push(part));
        reply.once('end', () =>
          resolve({ status: reply.statusCode!, body: Buffer.concat(parts).toString() }),
        );
        reply.once('error', reject);
      },
    );
    outgoing.setTimeout(2000, () => outgoing.destroy(new Error('HTTPS fixture timeout')));
    outgoing.once('error', reject);
    outgoing.end();
  });
}

test('Application HTTPS file configuration preserves routing, OpenAPI, readiness and secret-reference redaction', async () => {
  const app = await createApplication({
    service,
    http: { protocol: 'https', host: '127.0.0.1', port: 0, tls: files() },
    plugins: [logging(), apiPlugin()],
  });
  app.api.get('/', {
    auth: { required: false },
    schema: {
      response: {
        type: 'object',
        properties: { secured: { type: 'boolean' } },
        required: ['secured'],
        additionalProperties: false,
      },
    },
    handler: () => ({ secured: true }),
  });
  assert.equal(
    (app.config.snapshot() as { http: { tls: { privateKeyFile: string } } }).http.tls
      .privateKeyFile,
    '[REDACTED]',
  );
  try {
    await app.start();
    const native = app.api.native() as FastifyInstance;
    const address = native.server.address();
    assert.ok(address && typeof address === 'object');
    const origin = `https://127.0.0.1:${address.port}`;
    const ca = await readFile(cert);
    assert.deepEqual(await get(origin, ca), { status: 200, body: '{"secured":true}' });
    assert.equal((await get(origin, ca, '/readyz')).status, 200);
    assert.equal(app.api.openApiDocument().openapi, '3.1.0');
    await assert.rejects(get(origin), /certificate|self-signed/i);
  } finally {
    await app.stop();
  }
});

test('HTTPS files resolve only on activation, and invalid material fails startup without opening HTTP', async () => {
  const api = createApi({
    service,
    protocol: 'https',
    port: 0,
    tls: { ...files(), certificateFile: join(directory, 'missing-at-start.pem') },
  });
  const native = api.native();
  assert.equal(native.server.listening, false);
  await assert.rejects(api.start(), code('EK_HTTP_TLS_CERT'));
  assert.equal(native.server.listening, false);
  await api.close();
});

test('Application startup preserves HTTPS material errors through rollback without exposing files', async () => {
  for (const privateKeyFile of [otherKey, join(directory, 'missing.key')]) {
    const app = await createApplication({
      service,
      http: { protocol: 'https', host: '127.0.0.1', port: 0, tls: { ...files(), privateKeyFile } },
      plugins: [logging(), apiPlugin()],
    });
    const server = (app.api as ManagedApiServer).native().server;
    try {
      await assert.rejects(app.start(), (error) => {
        assert.ok(error instanceof KitError);
        assert.equal(error.code, 'EK_HTTP_TLS_CERT');
        assert.equal(code('EK_HTTP_TLS_CERT')(error.cause), true);
        assert.equal(JSON.stringify(error).includes(directory), false);
        return true;
      });
      assert.equal(app.state, 'CLOSED');
      assert.equal(server.listening, false);
    } finally {
      await app.stop();
    }
  }
});

test('Application bind conflicts keep the listener error and leave the original endpoint available', async () => {
  const first = createApi({ service, host: '127.0.0.1', port: 0, tls: files() });
  await first.start();
  try {
    const address = first.native().server.address();
    assert.ok(address && typeof address === 'object');
    const shared = { host: '127.0.0.1', port: address.port };
    for (const http of [shared, { ...shared, protocol: 'https' as const, tls: files() }]) {
      const app = await createApplication({ service, http, plugins: [logging(), apiPlugin()] });
      const server = (app.api as ManagedApiServer).native().server;
      try {
        await assert.rejects(app.start(), code('EK_HTTP_LISTEN'));
        assert.equal(server.listening, false);
        assert.equal(app.state, 'CLOSED');
        assert.equal((await get(first.address()!, await readFile(cert), '/livez')).status, 200);
      } finally {
        await app.stop();
      }
    }
  } finally {
    await first.close();
  }
});

test('HTTP and HTTPS discriminants reject ambiguity, insecure versions, h2c and production port zero', async () => {
  for (const http of [
    { host: '127.0.0.1', port: 0, tls: files() },
    { protocol: 'http', host: '127.0.0.1', port: 0, tls: files() },
    { protocol: 'http', host: '127.0.0.1', port: 0, http2: false },
    { protocol: 'https', host: '127.0.0.1', port: 0 },
    { protocol: 'https', host: '127.0.0.1', port: 0, tls: { ...files(), minVersion: 'TLSv1.1' } },
  ])
    await assert.rejects(
      createApplication({
        service,
        http: http as HttpServerOptions,
        plugins: [logging(), apiPlugin()],
      }),
      code('EK_CONFIG_INVALID'),
    );
  for (const tls of [null, { key: 'wrong', cert: 'wrong', extra: true }])
    assert.throws(
      () => createApi({ service, tls } as unknown as ApiOptions),
      code('EK_HTTP_TLS_CONFIG'),
    );
  assert.throws(
    () => createApi({ service, protocol: 'http', tls: files() }),
    code('EK_HTTP_TLS_CONFIG'),
  );
  assert.throws(() => createApi({ service, protocol: 'https' }), code('EK_HTTP_TLS_CONFIG'));
  assert.throws(() => createApi({ service, http2: false }), code('EK_HTTP_TLS_CONFIG'));
  assert.throws(() => createApi({ service, http2: true }), code('EK_HTTP_TLS_CONFIG'));
  for (const environment of ['production', 'development'] as const) {
    await assert.rejects(
      createApplication({
        service: { ...service, environment },
        http: { host: '127.0.0.1', port: 0 },
        plugins: [logging(), apiPlugin()],
      }),
      code('EK_CONFIG_INVALID'),
    );
    assert.throws(
      () => createApi({ service: { ...service, environment }, port: 0 }),
      code('EK_HTTP_TLS_CONFIG'),
    );
  }
});

test('Explicit API registration without ApplicationOptions.http starts no implicit network listener', async () => {
  const app = await createApplication({ service, plugins: [logging(), apiPlugin()] });
  try {
    await app.start();
    const native = app.api.native() as FastifyInstance;
    assert.equal(native.server.listening, false);
    assert.equal(native.server.address(), null);
    assert.equal(app.state, 'READY');
    assert.equal(app.api.openApiDocument().openapi, '3.1.0');
  } finally {
    await app.stop();
  }
});

test('HTTPS bind failures retain a stable error and do not close another listener', async () => {
  const first = createApi({ service, port: 0, tls: files() });
  await first.start();
  const address = first.native().server.address();
  assert.ok(address && typeof address === 'object');
  const second = createApi({ service, port: address.port, tls: files() });
  const secondNative = second.native();
  try {
    await assert.rejects(second.start(), code('EK_HTTP_LISTEN'));
    assert.equal(first.native().server.listening, true);
    assert.equal(secondNative.server.listening, false);
  } finally {
    await second.close();
    await first.close();
  }
});

/** Observe actual listener events independently of request and tenant counters. */
function transportMetrics() {
  const rows: { name: string; value: number; labels: unknown }[] = [];
  const record: Telemetry['addCounter'] = (name, value, labels) => {
    rows.push({ name, value, labels });
  };
  const telemetry: Telemetry = {
    addCounter: record,
    setGauge: record,
    recordHistogram: record,
    async measure(_name, work) {
      return work();
    },
    async withSpan(_name, work) {
      return work();
    },
    async flush() {},
  };
  return { telemetry, samples: (name: string) => rows.filter((row) => row.name === name) };
}

test('The managed HTTPS listener enforces configured client trust and minimum TLS before routes run', async () => {
  const { telemetry, samples } = transportMetrics();
  let calls = 0;
  const api = createApi({
    service,
    telemetry,
    port: 0,
    tls: { ...files(), caFile: cert, clientCertificate: 'required', minVersion: 'TLSv1.3' },
  });
  api.get('/', {
    auth: { required: false },
    schema: {
      response: {
        type: 'object',
        properties: { secured: { type: 'boolean' } },
        required: ['secured'],
        additionalProperties: false,
      },
    },
    handler: () => {
      calls++;
      return { secured: true };
    },
  });
  const ca = await readFile(cert),
    clientKey = await readFile(key),
    foreignCert = await readFile(otherCert),
    foreignKey = await readFile(otherKey);
  try {
    await api.start();
    const origin = api.address();
    assert.ok(origin);
    await assert.rejects(get(origin, ca));
    await assert.rejects(get(origin, ca, '/', { cert: foreignCert, key: foreignKey }));
    await assert.rejects(get(origin, ca, '/', { cert: ca, key: clientKey, maxVersion: 'TLSv1.2' }));
    assert.equal(calls, 0);
    assert.deepEqual(samples('http.server.request.duration'), []);
    assert.equal((await get(origin, ca, '/', { cert: ca, key: clientKey })).status, 200);
    assert.equal(calls, 1);
    for (const [name, count] of [
      ['arkenivajs.http.tls.handshake.errors', 3],
      ['arkenivajs.http.tls.handshakes', 1],
    ] as const) {
      assert.deepEqual(
        samples(name),
        Array.from({ length: count }, () => ({
          name,
          value: 1,
          labels: { 'url.scheme': 'https' },
        })),
      );
    }
    assert.equal(samples('http.server.request.duration').length, 1);
  } finally {
    await api.close();
    clientKey.fill(0);
    foreignKey.fill(0);
  }
});

test('Legacy and explicit plain HTTP application settings remain equivalent', async () => {
  for (const protocol of [undefined, 'http'] as const) {
    const app = await createApplication({
      service,
      http: { ...(protocol === undefined ? {} : { protocol }), host: '127.0.0.1', port: 0 },
      plugins: [logging(), apiPlugin()],
    });
    try {
      await app.start();
      const native = app.api.native() as FastifyInstance;
      const address = native.server.address();
      assert.ok(address && typeof address === 'object');
      const result = await fetch(`http://127.0.0.1:${address.port}/livez`);
      assert.equal(result.status, 200);
    } finally {
      await app.stop();
    }
  }
});

async function h2Get(session: ClientHttp2Session, path = '/') {
  return await new Promise<{ status: number; body: string }>((resolve, reject) => {
    const stream = session.request({ ':path': path });
    let status: number | undefined;
    const parts: Buffer[] = [];
    stream.once('response', (headers) => {
      status = Number(headers[':status']);
    });
    stream.on('data', (part: Buffer) => parts.push(part));
    stream.once('end', () =>
      status === undefined
        ? reject(new Error('The HTTP2 stream ended without response headers'))
        : resolve({ status, body: Buffer.concat(parts).toString() }),
    );
    stream.once('error', reject);
    stream.setTimeout(2000, () => stream.destroy(new Error('HTTP2 fixture timeout')));
    stream.end();
  });
}

const securedRoute = (handler: () => unknown) => ({
  auth: { required: false as const },
  schema: {
    response: {
      type: 'object',
      properties: { secured: { type: 'boolean' } },
      required: ['secured'],
      additionalProperties: false,
    },
  },
  handler,
});

test('Secure HTTP2 negotiates h2 and preserves HTTP1 fallback on the same Fastify routes', async () => {
  const { telemetry, samples } = transportMetrics();
  const api = createApi({ service, port: 0, http2: true, tls: files(), telemetry });
  api.get(
    '/',
    securedRoute(() => ({ secured: true })),
  );
  let session: ClientHttp2Session | undefined;
  try {
    await api.start();
    const origin = api.address();
    assert.ok(origin);
    const ca = await readFile(cert);
    session = connectHttp2(origin, { ca });
    session.on('error', () => undefined);
    await once(session, 'connect');
    assert.equal(session.alpnProtocol, 'h2');
    assert.deepEqual(await h2Get(session), { status: 200, body: '{"secured":true}' });
    assert.deepEqual(await get(origin, ca), { status: 200, body: '{"secured":true}' });
    assert.equal((await h2Get(session, '/readyz')).status, 200);
    assert.equal(api.openApiDocument().openapi, '3.1.0');
    await api.close({ timeoutMs: 1000 });
    const versions = ['2', '1.1'].map((version) => ({
      'url.scheme': 'https',
      'network.protocol.version': version,
      route: '/',
    }));
    assert.deepEqual(
      samples('http.server.request.duration').map((row) => row.labels),
      versions.map((labels) => ({ ...labels, method: 'GET', status_code: 200 })),
    );
    assert.deepEqual(
      samples('arkenivajs.http.body.bytes').map((row) => row.labels),
      versions.map((labels) => ({ ...labels, direction: 'server.response' })),
    );
    assert.deepEqual(
      samples('http.server.active_requests'),
      versions.flatMap((labels) =>
        [1, 0].map((value) => ({
          name: 'http.server.active_requests',
          value,
          labels: { ...labels, method: 'GET' },
        })),
      ),
    );
    assert.equal(samples('arkenivajs.http.tls.handshakes').length, 2);
    assert.deepEqual(samples('arkenivajs.http.tls.handshake.errors'), []);
    // Native socket close callbacks may run after the server close promise.
    const connections = () => samples('arkenivajs.http.connections.active');
    for (let i = 0; i < 100 && connections().at(-1)?.value !== 0; i++) await delay(5);
    assert.deepEqual(
      connections().map((row) => row.value),
      [1, 2, 1, 0],
    );
    for (const row of connections()) assert.deepEqual(row.labels, { 'url.scheme': 'https' });
  } finally {
    session?.destroy();
    await api.close().catch(() => undefined);
  }
});

test('Concurrent HTTP2 and fallback requests count active work per negotiated version', async () => {
  const { telemetry, samples } = transportMetrics();
  const api = createApi({ service, port: 0, http2: true, tls: files(), telemetry });
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let calls = 0;
  api.get(
    '/',
    securedRoute(async () => {
      if (++calls === 2) release();
      await gate;
      return { secured: true };
    }),
  );
  let session: ClientHttp2Session | undefined;
  try {
    await api.start();
    const origin = api.address()!;
    const ca = await readFile(cert);
    session = connectHttp2(origin, { ca });
    session.on('error', () => undefined);
    await once(session, 'connect');
    const responses = await Promise.all([h2Get(session), get(origin, ca)]);
    assert.deepEqual(
      responses.map((response) => response.status),
      [200, 200],
    );
    const active = samples('http.server.active_requests');
    assert.deepEqual(
      active.map((row) => row.value),
      [1, 1, 0, 0],
    );
    for (const version of ['2', '1.1']) {
      const rows = active.filter(
        (row) => (row.labels as Record<string, unknown>)['network.protocol.version'] === version,
      );
      assert.deepEqual(
        rows.map((row) => row.value),
        [1, 0],
      );
    }
  } finally {
    release();
    session?.destroy();
    await api.close({ timeoutMs: 2000 });
  }
});

test('Application HTTP2 activation drains an accepted stream without forbidden HTTP1 connection headers', async () => {
  const app = await createApplication({
    service,
    http: { protocol: 'https', host: '127.0.0.1', port: 0, tls: files(), http2: true },
    plugins: [logging(), apiPlugin()],
  });
  let entered!: () => void, release!: () => void;
  const started = new Promise<void>((resolve) => {
    entered = resolve;
  });
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  app.api.get(
    '/',
    securedRoute(async () => {
      entered();
      await gate;
      return { secured: true };
    }),
  );
  let session: ClientHttp2Session | undefined;
  try {
    await app.start();
    const native = app.api.native() as FastifyInstance;
    const address = native.server.address();
    assert.ok(address && typeof address === 'object');
    session = connectHttp2(`https://127.0.0.1:${address.port}`, { ca: await readFile(cert) });
    session.on('error', () => undefined);
    await once(session, 'connect');
    const pending = h2Get(session);
    await started;
    const stopping = app.stop({ timeoutMs: 1000 });
    await delay(10);
    release();
    assert.deepEqual(await pending, { status: 200, body: '{"secured":true}' });
    await stopping;
    assert.equal(app.state, 'CLOSED');
    assert.equal(native.server.listening, false);
  } finally {
    release();
    session?.destroy();
    await app.stop().catch(() => undefined);
  }
});

test('Forced HTTP2 shutdown aborts an uncooperative stream and releases its native listener', async () => {
  const api = createApi({ service, port: 0, http2: true, tls: files() });
  let entered!: () => void, release!: () => void;
  const started = new Promise<void>((resolve) => {
    entered = resolve;
  });
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  api.get(
    '/',
    securedRoute(async () => {
      entered();
      await gate;
      return { secured: true };
    }),
  );
  let session: ClientHttp2Session | undefined;
  const native = api.native();
  try {
    await api.start();
    const origin = api.address();
    assert.ok(origin);
    session = connectHttp2(origin, { ca: await readFile(cert) });
    session.on('error', () => undefined);
    await once(session, 'connect');
    const pending = h2Get(session);
    const rejected = assert.rejects(pending);
    await started;
    await assert.rejects(api.close({ timeoutMs: 20 }), code('EK_TIMEOUT'));
    await rejected;
    assert.equal(native.server.listening, false);
    assert.equal(api.stats().active, 0);
  } finally {
    release();
    session?.destroy();
    await api.close().catch(() => undefined);
  }
});

async function verifyNativeWss<RawServer extends RawServerBase>(api: ManagedApiServer<RawServer>) {
  const native = api.native();
  native.register(websocket, { options: { maxPayload: 1024, perMessageDeflate: false } });
  native.register(async (instance) => {
    instance.get('/ws', { websocket: true }, (socket) => {
      socket.on('message', (data, binary) => socket.send(data, { binary }));
    });
  });
  try {
    await api.start();
    const origin = api.address();
    assert.ok(origin);
    const client = `
        const socket = new WebSocket(process.argv[1]);
        const timer = setTimeout(() => { socket.close(); process.exitCode = 2; }, 2000);
        socket.addEventListener('open', () => socket.send('synthetic-echo'));
        socket.addEventListener('message', event => {
          if (event.data !== 'synthetic-echo') { process.exitCode = 3; socket.close(); return; }
          socket.close();
        });
        socket.addEventListener('close', () => { clearTimeout(timer); if (!process.exitCode) process.stdout.write('WSS verified'); });
        socket.addEventListener('error', () => { clearTimeout(timer); process.exitCode = 1; });
      `;
    const target = origin.replace('https:', 'wss:') + '/ws';
    await assert.rejects(
      execute(process.execPath, ['--input-type=module', '-e', client, target], { timeout: 5000 }),
    );
    const result = await execute(process.execPath, ['--input-type=module', '-e', client, target], {
      timeout: 5000,
      env: { ...process.env, NODE_EXTRA_CA_CERTS: cert },
    });
    assert.equal(result.stdout, 'WSS verified');
    await api.close({ timeoutMs: 1000 });
  } finally {
    await api.close().catch(() => undefined);
  }
}

test('The official WebSocket adapter upgrades WSS over HTTPS and HTTP2 HTTP1 fallback with actual CA validation', async () => {
  await verifyNativeWss(createApi({ service, port: 0, http2: false, tls: files() }));
  await verifyNativeWss(createApi({ service, port: 0, http2: true, tls: files() }));
});
