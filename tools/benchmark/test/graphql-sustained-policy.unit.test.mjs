// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { syncBuiltinESMExports } from 'node:module';
import fs, { mkdtemp, readFile, writeFile, stat, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { setTimeout as delay, setImmediate } from 'node:timers/promises';
import { createServer } from 'node:https';
import { createHttpTlsFixture } from '../http-tls.mjs';
import { createGraphqlSustainedCollector } from '../graphql-sustained.mjs';
import { createMeter, createJsonlExporter } from '@arkenivajs/metering';
import { captureGraphqlH2Usage } from '../graphql-h2-evidence.mjs';
import {
  createGraphqlSustainedClient,
  graphqlSustainedRequest,
} from '../graphql-sustained-workload.mjs';
import {
  createGraphqlRawWriter,
  graphqlSustainedPlan,
  graphqlSustainedOffers,
} from '../graphql-sustained-policy.mjs';

test(
  'Raw capture preserves 200000 synthetic records and exact bytes with a 32 MiB JavaScript heap',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'gql-raw-memory-')),
      environment = { ...process.env };
    delete environment.BASH_ENV;
    delete environment.ENV;
    try {
      const observed = await promisify(execFile)(
        'bash',
        [
          '--noprofile',
          '--norc',
          '-c',
          'ulimit -c 0; exec "$@"',
          'graphql-raw-memory-bound',
          process.execPath,
          '--max-old-space-size=32',
          fileURLToPath(new URL('./fixtures/graphql-raw-pressure.mjs', import.meta.url)),
          directory,
        ],
        { env: environment, timeout: 25000, maxBuffer: 65536 },
      );
      assert.equal(observed.stderr, '');
      const result = JSON.parse(observed.stdout);
      assert.equal(result.synthetic, true);
      assert.equal(result.rows, 200000);
      assert.ok(result.bytes > 0 && result.bytes <= 16777216);
      assert.match(result.sha256, /^[0-9a-f]{64}$/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);

test('Raw capture preserves exact chunk bytes after partial writes and closes descriptors after failed writes', async (t) => {
  const nativeOpen = fs.open;
  for (const behavior of ['partial', 'zero', 'error']) {
    const directory = await mkdtemp(join(tmpdir(), 'gql-raw-write-')),
      path = join(directory, 'latency.jsonl');
    let handle,
      calls = 0;
    t.mock.method(fs, 'open', async (...args) => {
      const opened = await Reflect.apply(nativeOpen, fs, args);
      if (args[0] === path) {
        handle = opened;
        const nativeWrite = opened.write;
        t.mock.method(opened, 'write', async (buffer, offset, length) => {
          calls++;
          if (behavior === 'zero') return { bytesWritten: 0, buffer };
          if (behavior === 'error')
            throw Object.assign(new Error('Injected raw capture write failure'), { code: 'EIO' });
          return Reflect.apply(nativeWrite, opened, [buffer, offset, Math.min(length, 4093)]);
        });
      }
      return opened;
    });
    syncBuiltinESMExports();
    try {
      const writer = await createGraphqlRawWriter(path),
        records = Array.from({ length: 2000 }, (_value, index) => ({
          index,
          tenantIndex: index % 2,
          elapsedMs: index / 1000,
          error: null,
        }));
      for (const record of records) writer.append(record);
      if (behavior === 'partial') {
        const result = await writer.close(),
          expected = records.map((record) => JSON.stringify(record)).join('\n') + '\n',
          actual = await readFile(path, 'utf8');
        assert.equal(actual, expected);
        assert.equal(result.count, records.length);
        assert.equal(result.bytes, Buffer.byteLength(actual));
        assert.equal(result.sha256, createHash('sha256').update(actual).digest('hex'));
        assert.ok(calls > 1);
      } else {
        await assert.rejects(writer.close(), {
          code: behavior === 'zero' ? 'ERR_ASSERTION' : 'EIO',
        });
        assert.ok(calls > 0);
        assert.equal((await stat(path)).size, 0);
      }
      assert.equal(handle.fd, -1);
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
      await handle?.close();
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('GraphQL first-slice plans require an explicit scenario and retain normative measured duration', () => {
  const args = [
    '--measure',
    '--output',
    '/private/owned-graphql',
    '--scenario',
    'nested-loader',
    '--rate',
    '5',
    '--concurrency',
    '2',
  ];
  assert.deepEqual(graphqlSustainedPlan(args), {
    kind: 'measure',
    output: '/private/owned-graphql',
    scenario: 'nested-loader',
    protocol: 'https',
    rate: 5,
    concurrency: 2,
    load: 'open',
    maxObservations: 200000,
    maxRawBytes: 16777216,
    maxExportBytes: 33554432,
    warmupSeconds: 60,
    measuredSeconds: 180,
  });
  for (const [name, value] of [
    ['--rate', '0'],
    ['--rate', '51'],
    ['--concurrency', '100'],
    ['--protocol', 'http2'],
    ['--scenario', 'subscriptions'],
    ['--output', 'relative'],
  ]) {
    const index = args.indexOf(name),
      invalid = [...args];
    if (index >= 0) invalid[index + 1] = value;
    else invalid.push(name, value);
    assert.throws(() => graphqlSustainedPlan(invalid));
  }
  assert.throws(() => graphqlSustainedPlan([...args, '--rate', '5']));
  assert.throws(() => graphqlSustainedPlan(['--full', ...args.slice(1)]));
});

test('Simple-query explicitly selects all required concurrency sizes and independent bounded capacities', () => {
  const base = ['--measure', '--output', '/private/owned-graphql', '--scenario', 'simple-query'];
  for (const concurrency of [100, 500, 1000])
    for (const load of ['open', 'closed']) {
      const args = [...base, '--concurrency', String(concurrency), '--load', load];
      if (load === 'open') args.push('--rate', '1000');
      const plan = graphqlSustainedPlan(args);
      assert.equal(plan.concurrency, concurrency);
      assert.equal(plan.load, load);
      assert.equal(plan.rate, load === 'open' ? 1000 : null);
      assert.equal(plan.maxObservations, 200000);
      assert.equal(plan.maxRawBytes, 16777216);
      assert.equal(plan.maxExportBytes, 33554432);
    }
  const explicit = graphqlSustainedPlan([
    ...base,
    '--max-observations',
    '500000',
    '--max-raw-bytes',
    '67108864',
    '--max-export-bytes',
    '134217728',
  ]);
  assert.equal(explicit.maxObservations, 500000);
  assert.equal(explicit.maxRawBytes, 67108864);
  assert.equal(explicit.maxExportBytes, 134217728);
  for (const extra of [
    ['--concurrency', '99'],
    ['--max-observations', '1000001'],
    ['--max-raw-bytes', '67108865'],
    ['--max-export-bytes', '1048575'],
    ['--max-export-bytes', '134217729'],
    ['--max-export-bytes', 'NaN'],
    ['--max-export-bytes', '1048576.5'],
    ['--load', 'closed', '--rate', '2'],
  ])
    assert.throws(() => graphqlSustainedPlan([...base, ...extra]));
});

test('Collector byte capacity rejects unsafe values without coercion before opening a listener', async () => {
  let coerced = 0;
  const hostile = {
    valueOf() {
      coerced++;
      throw new Error('Forbidden capacity coercion');
    },
  };
  for (const value of [
    hostile,
    null,
    false,
    NaN,
    Infinity,
    -1,
    0,
    1048575,
    1048576.5,
    134217729,
    '33554432',
    33554432n,
  ])
    await assert.rejects(createGraphqlSustainedCollector([], value));
  assert.equal(coerced, 0);
});

test('Usage reader rejects invalid row and byte bounds before accessing the filesystem', async () => {
  for (const [rows, bytes] of [
    [0, 1],
    [1000001, 1],
    [1.5, 1],
    ['1', 1],
    [1, 0],
    [1, 268435457],
    [1, Infinity],
    [1, '1'],
  ])
    await assert.rejects(captureGraphqlH2Usage('/not-an-owned-usage-directory', [], rows, bytes), {
      code: 'ERR_ASSERTION',
    });
});

test('Actual stock JSONL rotations preserve complete SDK parentage under explicit reader bounds', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gql-usage-rotation-'));
  let exporter, meter;
  try {
    exporter = await createJsonlExporter({
      workspace: directory,
      path: 'usage.jsonl',
      maxFileBytes: 65536,
      retainedFiles: 16,
    });
    const tenant = Object.freeze({
      tenantId: 'owned-usage-tenant',
      identity: {
        subject: 'owned-subject',
        issuer: 'https://issuer.invalid',
        audience: ['api'],
        scopes: [],
        claims: {},
      },
      verifiedAt: new Date().toISOString(),
      source: 'oidc',
    });
    meter = createMeter({
      service: { name: 'usage-rotation-test', version: '1.0.0', environment: 'test' },
      auth: { isVerifiedTenant: (value) => value === tenant },
      exporter,
    });
    for (let index = 0; index < 200; index++) {
      const parent = meter.start({
        tenant,
        operation: 'POST /graphql',
        requestId: 'owned-request-' + index,
      });
      meter.run(parent, () => meter.start({ tenant, operation: 'graphql.query' }).end('ok'));
      parent.end('ok');
    }
    await meter.flush();
    assert.equal(meter.stats().enqueued, 400);
    assert.equal(meter.stats().exported, 400);
    assert.equal(meter.stats().dropped, 0);
    const observed = await captureGraphqlH2Usage(directory, [], 1000, 1048576);
    assert.ok(observed.members.length >= 2);
    assert.equal(observed.rows, 400);
    assert.equal(observed.httpParents, 200);
    assert.equal(observed.graphqlChildren, 200);
    assert.equal(observed.correctlyParented, 200);
    assert.equal(
      observed.members.reduce((sum, member) => sum + member.rows, 0),
      400,
    );
    assert.equal(
      observed.members.reduce((sum, member) => sum + member.bytes, 0),
      observed.bytes,
    );
    await assert.rejects(captureGraphqlH2Usage(directory, [], 399, 1048576), {
      code: 'ERR_ASSERTION',
    });
    await assert.rejects(captureGraphqlH2Usage(directory, [], 1000, 1000), {
      code: 'ERR_ASSERTION',
    });
    assert.equal(
      (await captureGraphqlH2Usage(directory, [], 1000, 1048576)).sha256,
      observed.sha256,
    );
  } finally {
    try {
      await meter?.close();
    } finally {
      try {
        await exporter?.close();
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  }
});

test('Usage evidence rejects duplicate event identities independently of operation identities', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gql-event-identity-'));
  let meter, exporter;
  try {
    exporter = await createJsonlExporter({ workspace: directory, path: 'usage.jsonl' });
    const tenant = Object.freeze({
      tenantId: 'owned-event-tenant',
      identity: {
        subject: 'owned-event-subject',
        issuer: 'https://issuer.invalid',
        audience: ['api'],
        scopes: [],
        claims: {},
      },
      verifiedAt: new Date().toISOString(),
      source: 'oidc',
    });
    meter = createMeter({
      service: { name: 'event-identity-test', version: '1.0.0', environment: 'test' },
      auth: { isVerifiedTenant: (value) => value === tenant },
      exporter,
    });
    for (let index = 0; index < 2; index++) {
      const parent = meter.start({
        tenant,
        operation: 'POST /graphql',
        requestId: 'owned-event-request-' + index,
      });
      meter.run(parent, () => meter.start({ tenant, operation: 'graphql.query' }).end('ok'));
      parent.end('ok');
    }
    await meter.close();
    const path = join(directory, 'usage.jsonl'),
      original = await readFile(path, 'utf8'),
      events = original.trim().split('\n').map(JSON.parse),
      verified = await captureGraphqlH2Usage(directory, []);
    assert.equal(verified.rows, 4);
    assert.equal(verified.correctlyParented, 2);
    for (const field of ['eventId', 'operationId']) {
      const changed = events.map((event) => ({ ...event }));
      changed[1][field] = changed[0][field];
      // Alter only a closed, private fixture; all other event fields stay unchanged.
      await writeFile(path, changed.map((event) => JSON.stringify(event)).join('\n') + '\n');
      await assert.rejects(captureGraphqlH2Usage(directory, []), { code: 'ERR_ASSERTION' });
    }
    await writeFile(path, original);
    assert.equal((await captureGraphqlH2Usage(directory, [])).sha256, verified.sha256);
  } finally {
    try {
      await meter?.close();
    } finally {
      try {
        await exporter?.close();
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  }
});

test('Actual collector quota, private-value and metric-label refusals never append rejected exports', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gql-export-quota-')),
    forbidden = 'never-export-fixture-value';
  let collector;
  try {
    collector = await createGraphqlSustainedCollector([forbidden], 1048576);
    await collector.begin(directory);
    const body = JSON.stringify({ resourceMetrics: [], padding: 'x'.repeat(650000) }),
      send = async (value) => {
        const response = await globalThis.fetch(collector.endpoint + '/v1/metrics', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: value,
        });
        await response.arrayBuffer();
        return response.status;
      };
    assert.equal(await send(body), 200);
    assert.equal(await send(body), 400);
    assert.equal(await send(JSON.stringify({ value: forbidden })), 400);
    assert.equal(
      await send(
        JSON.stringify({
          resourceMetrics: [
            {
              scopeMetrics: [
                {
                  metrics: [
                    {
                      name: 'owned.metric',
                      gauge: {
                        dataPoints: [
                          {
                            asDouble: 1,
                            attributes: [
                              { key: 'tenantId', value: { stringValue: 'forbidden-label' } },
                            ],
                          },
                        ],
                      },
                    },
                  ],
                },
              ],
            },
          ],
        }),
      ),
      400,
    );
    const observed = await collector.end(),
      retained = await readFile(join(directory, 'otlp.jsonl'), 'utf8');
    assert.equal(observed.maximumAcceptedExportBytes, 1048576);
    assert.equal(observed.receivedBodies, 1);
    assert.equal(observed.receivedBytes, Buffer.byteLength(body));
    assert.equal(observed.failures, 3);
    assert.equal(retained, body + '\n');
    assert.equal(retained.includes(forbidden), false);
    assert.equal(retained.includes('tenantId'), false);
  } finally {
    try {
      await collector?.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('GraphQL raw observations preserve exact private bytes and refuse overflow, unknown data, existing files and symlinks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'gqlraw-'));
  let writer;
  try {
    const path = join(directory, 'latency.jsonl');
    writer = await createGraphqlRawWriter(path, 128);
    const row = { index: 0, tenantIndex: 0, elapsedMs: 1.25, error: null };
    writer.append(row);
    assert.throws(() => writer.append({ ...row, secret: 'not-allowed' }));
    assert.throws(() => writer.append({ ...row, elapsedMs: NaN }));
    writer.append({ ...row, index: 1, tenantIndex: 1 });
    assert.throws(() => writer.append({ ...row, index: 2 }));
    const result = await writer.close();
    writer = undefined;
    const bytes = await readFile(path);
    assert.equal(result.count, 2);
    assert.equal(result.bytes, bytes.length);
    assert.equal(result.sha256, createHash('sha256').update(bytes).digest('hex'));
    assert.deepEqual(bytes.toString('utf8').trim().split('\n').map(JSON.parse), [
      row,
      { ...row, index: 1, tenantIndex: 1 },
    ]);
    await assert.rejects(createGraphqlRawWriter(path));
    const linked = join(directory, 'linked');
    await symlink(path, linked);
    await assert.rejects(createGraphqlRawWriter(linked));
    assert.deepEqual(await readFile(path), bytes);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
  } finally {
    try {
      if (writer) await writer.close();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('GraphQL offers retain actual successes and failures without retrying work', async () => {
  let calls = 0;
  const records = [];
  const result = await graphqlSustainedOffers(
    async (_index, tenant) => {
      calls++;
      assert.ok([0, 1].includes(tenant));
      if (calls === 2) throw new Error('Owned refusal');
    },
    { rate: 2, seconds: 1, concurrency: 1 },
    { append: (row) => records.push(row) },
  );
  assert.equal(calls, 2);
  assert.equal(result.offered, 2);
  assert.equal(result.completed, 1);
  assert.equal(result.errors, 1);
  assert.equal(records.length, 2);
  assert.deepEqual(
    records.map((row) => row.error),
    [null, 'operation'],
  );
  assert.equal(result.pending, 0);
  assert.equal(result.schedulingDrops + result.saturationDrops, 0);
});

test('Early timer wakes cannot advance GraphQL offers or shorten the complete measurement window', async () => {
  let now = 0,
    waits = 0;
  const calls = [];
  const result = await graphqlSustainedOffers(
    (index) => {
      calls.push({ index, at: now });
    },
    { rate: 10, seconds: 1, concurrency: 1 },
    undefined,
    {
      now: () => now,
      async wait(milliseconds) {
        assert.ok(++waits < 50, 'Deadline waiting must remain bounded for this progressing clock');
        await setImmediate();
        now += Math.max(0, milliseconds - 0.25);
        await setImmediate();
      },
    },
  );
  assert.equal(result.completed, 10);
  for (const name of ['errors', 'schedulingDrops', 'saturationDrops', 'pending'])
    assert.equal(result[name], 0);
  assert.ok(
    calls.every((call) => call.at >= call.index * 100),
    'No callback may precede its fixed offered slot',
  );
  assert.ok(result.elapsedMs >= 1000, 'The complete nominal window must elapse');
});

test('GraphQL concurrency saturation is visible and cannot become a hidden work queue', async () => {
  let calls = 0;
  const result = await graphqlSustainedOffers(
    async () => {
      calls++;
      await delay(1100);
    },
    { rate: 4, seconds: 1, concurrency: 1 },
  );
  assert.equal(calls, 1);
  assert.equal(result.completed, 1);
  assert.equal(result.errors, 0);
  assert.equal(result.saturationDrops + result.schedulingDrops, 3);
  assert.equal(result.pending, 0);
});

test('GraphQL raw capacity failure propagates after physical work retirement', async () => {
  let calls = 0;
  await assert.rejects(
    graphqlSustainedOffers(
      async () => {
        calls++;
      },
      { rate: 1, seconds: 1, concurrency: 1 },
      {
        append() {
          throw new Error('Owned raw capacity');
        },
      },
    ),
    /Owned raw capacity/,
  );
  assert.equal(calls, 1);
});

test('Closed-loop clients each own one active operation and report actual work after the deadline drains', async () => {
  let active = 0,
    peak = 0,
    retired = 0;
  const observed = await graphqlSustainedOffers(
    async () => {
      active++;
      peak = Math.max(peak, active);
      try {
        await delay(1100);
      } finally {
        active--;
        retired++;
      }
    },
    { load: 'closed', rate: null, seconds: 1, concurrency: 2 },
  );
  assert.equal(peak, 2);
  assert.equal(active, 0);
  assert.equal(retired, 2);
  assert.equal(observed.logicalClients, 2);
  assert.deepEqual(observed.clientOperations, [1, 1]);
  assert.equal(observed.offered, 2);
  assert.equal(observed.started, 2);
  assert.equal(observed.completed, 2);
  assert.equal(observed.completedAfterWindow, 2);
  assert.ok(observed.drainElapsedMs > 0);
  assert.equal(observed.schedulingDrops + observed.saturationDrops + observed.errors, 0);
});

test('Closed-loop observation capacity explicitly fails after admitted work retires instead of returning a short valid window', async () => {
  let calls = 0,
    retired = 0;
  await assert.rejects(
    graphqlSustainedOffers(
      async () => {
        calls++;
        try {
          await delay(5);
        } finally {
          retired++;
        }
      },
      { load: 'closed', rate: null, seconds: 1, concurrency: 2, maxObservations: 1 },
    ),
    (error) =>
      error.code === 'ERR_BENCHMARK_CAPACITY' && /observation capacity/.test(error.message),
  );
  assert.equal(calls, 1);
  assert.equal(retired, 1);
});

test(
  'Actual HTTPS client opens 100 concurrent requests without an Agent queue and physically retires every response',
  { timeout: 15000 },
  async () => {
    const tls = await createHttpTlsFixture(),
      transport = createGraphqlSustainedClient('https', 100),
      sockets = new Set(),
      responses = new Set();
    let server,
      releaseTimer,
      guardTimer,
      received = 0,
      peak = 0,
      writer;
    try {
      server = createServer(
        {
          key: await readFile(tls.privateKeyFile),
          cert: await readFile(tls.certificateFile),
          minVersion: 'TLSv1.3',
        },
        (_request, response) => {
          received++;
          responses.add(response);
          peak = Math.max(peak, responses.size);
          response.once('close', () => responses.delete(response));
          if (received === 100)
            releaseTimer = setTimeout(() => {
              for (const pending of responses) {
                pending.writeHead(200, { 'content-type': 'application/json' });
                pending.end('{"data":{"ping":"pong"}}');
              }
            }, 1100);
        },
      );
      server.on('connection', (socket) => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
      });
      await new Promise((done, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', done);
      });
      guardTimer = setTimeout(() => {
        for (const pending of responses) {
          pending.writeHead(503);
          pending.end('{}');
        }
      }, 5000);
      const fixture = {
          tokens: ['owned-native-transport-control'],
          ca: (await readFile(tls.certificateFile)).toString('base64'),
        },
        target = {
          protocol: 'https',
          origin: 'https://127.0.0.1:' + server.address().port,
          agent: transport.agent,
        };
      writer = await createGraphqlRawWriter(join(dirname(tls.privateKeyFile), '100-client.jsonl'));
      const observed = await graphqlSustainedOffers(
        async () => {
          const result = await graphqlSustainedRequest(target, fixture, { query: '{ ping }' });
          assert.equal(result.status, 200);
          assert.deepEqual(result.body, { data: { ping: 'pong' } });
        },
        { load: 'closed', rate: null, seconds: 1, concurrency: 100 },
        writer,
      );
      const raw = await writer.close();
      writer = undefined;
      assert.equal(received, 100);
      assert.equal(peak, 100);
      assert.equal(observed.completed, 100);
      assert.equal(raw.count, 100);
      const actual = transport.snapshot();
      assert.equal(actual.configuredMaxSockets, 100);
      assert.equal(actual.started, 100);
      assert.equal(actual.completed, 100);
      assert.equal(actual.peakInFlight, 100);
      assert.equal(actual.peakAgentQueued, 0);
      assert.equal(actual.errors + actual.inFlight, 0);
      assert.deepEqual(actual.statuses, { 200: 100 });
      assert.equal(
        observed.clientOperations.every((value) => value === 1),
        true,
      );
    } finally {
      clearTimeout(releaseTimer);
      clearTimeout(guardTimer);
      transport.close();
      if (writer) await writer.close();
      for (const socket of sockets) socket.destroy();
      if (server) await new Promise((done) => server.close(done));
      await tls.close();
    }
  },
);
