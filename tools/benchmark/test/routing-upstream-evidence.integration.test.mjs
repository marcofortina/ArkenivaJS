// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, rm, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { createJsonlExporter, createMeter } from '@arkenivajs/metering';
import { startRoutingUpstreamAuthority } from '../routing-upstream-fixture.mjs';
import { createRoutingUpstreamServer } from '../routing-upstream-workload.mjs';
import { readUpstreamUsage, closeUpstreamResources } from '../routing-upstream-evidence.mjs';

test(
  'Cleanup rejection preserves its code while independently retiring the issuer and private PKI',
  { timeout: 10000 },
  async () => {
    const authority = await startRoutingUpstreamAuthority(),
      listener = createServer();
    await new Promise((done) => listener.listen(0, '127.0.0.1', done));
    try {
      const failures = await closeUpstreamResources([
        [
          'collector-listener-cleanup',
          async () => {
            await new Promise((done) => listener.close(done));
            throw Object.assign(new Error('Owned cleanup rejection'), { code: 'EIO' });
          },
        ],
        ['authority-cleanup', () => authority.close()],
      ]);
      assert.deepEqual(failures, [
        { stage: 'collector-listener-cleanup', name: 'Error', code: 'EIO' },
      ]);
      assert.equal(listener.listening, false);
      await assert.rejects(readFile(authority.fixture.privateKeyFile), { code: 'ENOENT' });
    } finally {
      if (listener.listening) await new Promise((done) => listener.close(done));
      await authority.close();
    }
  },
);

// The forced small policy tests public exporter rotation, not a sustained throughput claim.
test(
  'Actual public JSONL rotation retains each upstream child and its distinct HTTP byte owner',
  { timeout: 15000 },
  async () => {
    const root = await mkdtemp(join(tmpdir(), 'arkenivajs-upstream-rotation-')),
      output = join(root, 'usage'),
      authority = await startRoutingUpstreamAuthority();
    let server, meter;
    try {
      await mkdir(output, { mode: 0o700 });
      server = await createRoutingUpstreamServer(authority.fixture, 'FRAMEWORK', root);
      const auth = server.auth,
        tenants = await Promise.all(
          [authority.fixture.token, authority.fixture.otherToken].map(async (token) =>
            auth.tenantFrom(await auth.verifyBearer('Bearer ' + token)),
          ),
        );
      meter = createMeter({
        service: { name: 'owned-upstream-rotation', version: '1.0.0', environment: 'test' },
        auth,
        exporter: await createJsonlExporter({
          workspace: output,
          path: 'usage.jsonl',
          maxFileBytes: 65536,
          retainedFiles: 5,
        }),
        flushIntervalMs: 60000,
      });
      for (let index = 0; index < 60; index++) {
        const tenant = tenants[index % 2],
          requestId = 'owned-rotation-' + index,
          parent = meter.start({ tenant, requestId, operation: 'http.request' });
        parent.recordOperation('http.requests');
        parent.recordUsage('http.response.bytes', { value: 25, unit: 'bytes', source: 'observed' });
        meter.run(parent, () => {
          const child = meter.start({ tenant, requestId, operation: 'orders.partner' });
          child.recordOperation('tenant.routing.operations');
          child.recordUsage('http.client.response.bytes', {
            value: 25,
            unit: 'bytes',
            source: 'observed',
          });
          child.end('ok');
        });
        parent.end('ok');
        if (index % 10 === 9) await meter.flush();
      }
      await meter.flush();
      const usage = await readUpstreamUsage(output, authority.fixture);
      assert.equal(usage.httpParents, 60);
      assert.equal(usage.routingChildren, 60);
      assert.equal(usage.successfulChildren, 60);
      assert.equal(usage.rows, 120);
      assert.ok(usage.members.length >= 2);
      assert.ok(usage.bytes > 65536);
      for (const member of usage.members) {
        const bytes = await readFile(join(output, member.file));
        assert.equal(bytes.length, member.bytes);
        assert.equal(createHash('sha256').update(bytes).digest('hex'), member.sha256);
      }
      assert.equal(meter.stats().dropped, 0);
      assert.equal(meter.stats().failedExports, 0);
    } finally {
      try {
        await meter?.close();
      } finally {
        try {
          await server?.close();
        } finally {
          await authority.close();
          await rm(root, { recursive: true, force: true });
        }
      }
    }
  },
);
