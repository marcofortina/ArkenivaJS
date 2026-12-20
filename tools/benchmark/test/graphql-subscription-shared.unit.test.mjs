// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, readFile, readdir, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import net from 'node:net';
import { syncBuiltinESMExports } from 'node:module';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { selectSharedProductionPort } from '../graphql-subscription-shared-server.mjs';
import { SharedCounterProvider } from '../../../examples/graphql/dist/shared-counter.js';
import {
  sharedFixtureConfiguration,
  sharedMetadata,
  sharedPrivateValues,
  sharedPrivacyScanner,
  sharedLoadPlan,
} from '../graphql-subscription-shared-policy.mjs';
import {
  captureSharedArtifacts,
  saveSharedReport,
} from '../graphql-subscription-shared-evidence.mjs';

function configuration() {
  const directory = join(tmpdir(), 'owned-shared-policy-inputs'),
    url = new URL('tls://localhost:14222');
  url.username = 'synthetic';
  url.password = 'synthetic';
  for (const key of ['caFile', 'certFile', 'keyFile'])
    url.searchParams.set(key, join(directory, key + '.pem'));
  url.searchParams.set('prefix', 'owned.');
  const closed = new URL(url);
  closed.port = '14223';
  return {
    ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK: '1',
    ARKENIVA_GRAPHQL_PRODUCTION_FIXTURE: '1',
    ARKENIVA_NATS_DISPOSABLE: '1',
    ARKENIVA_GRAPHQL_AUTHORITY_HOST: 'owned-authority.invalid',
    ARKENIVA_GRAPHQL_AUTHORITY_CERT: join(directory, 'cert.pem'),
    ARKENIVA_GRAPHQL_AUTHORITY_KEY: join(directory, 'key.pem'),
    ARKENIVA_GRAPHQL_SHARED_CA: join(directory, 'ca.pem'),
    ARKENIVA_NATS_URL: url.href,
    ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL: closed.href,
  };
}

test('Shared load plans preserve four peers and bound the explicit 100-peer corpus', () => {
  const legacy = sharedLoadPlan(),
    scale = sharedLoadPlan(100);
  assert.equal(legacy.connections, 4);
  assert.equal(legacy.connectionsPerPod, 2);
  assert.equal(legacy.sourceCapacityPerPod, 4);
  assert.equal(legacy.expectedDeliveriesPerProfile, 11);
  assert.equal(legacy.maximumRawBytes, 65536);
  assert.equal(scale.applicationPods, 4);
  assert.equal(scale.connectionsPerPod, 25);
  assert.equal(scale.sourceCapacityPerPod, 25);
  assert.equal(scale.expectedDeliveriesPerProfile, 288);
  assert.equal(scale.expectedCrossProcessDeliveriesPerProfile, 212);
  assert.equal(scale.sourceQueueCapacity, 4);
  assert.equal(scale.idleMilliseconds, 1200);
  assert.equal(Object.isFrozen(scale), true);
  for (const value of ['100', 0, 1, 50, 101, Infinity, NaN, {}, null])
    assert.throws(() => sharedLoadPlan(value));
});

test('The example adapter rejects arbitrary capacity while preserving its four-source default', async () => {
  const namespace = 'a'.repeat(24);
  for (const count of [undefined, 1, 4, 25, 32]) {
    const provider = new SharedCounterProvider(namespace, count);
    assert.equal(provider.stats().active, 0);
    await provider.port.close();
  }
  for (const count of ['25', 0, -1, 1.5, 33, 50, 100, Infinity, NaN, null])
    assert.throws(() => new SharedCounterProvider(namespace, count), {
      code: 'EK_GQL_SUBSCRIPTION',
    });
});

test('Unreviewed shared connection flags fail before any output or fixture allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-plan-'));
  try {
    for (const suffix of [
      ['--connections', '0100'],
      ['--connections', '50'],
      ['--connections', '101'],
      ['--connections', '-1'],
      ['--connections'],
      ['--unknown', '100'],
    ])
      await assert.rejects(
        promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../graphql-subscription-shared.mjs', import.meta.url)),
            '--verify',
            '--output',
            join(directory, 'forbidden'),
            ...suffix,
          ],
          {
            timeout: 5000,
            maxBuffer: 65536,
            env: { ...process.env, ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK: '0' },
          },
        ),
      );
    assert.deepEqual(await readdir(directory), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Shared production fixture requires explicit mTLS/disposable inputs and an otherwise identical closed endpoint', () => {
  const environment = configuration();
  assert.equal(sharedFixtureConfiguration(environment).host, 'owned-authority.invalid');
  for (const key of Object.keys(environment)) {
    const absent = { ...environment };
    delete absent[key];
    assert.throws(() => sharedFixtureConfiguration(absent));
  }
  assert.throws(() =>
    sharedFixtureConfiguration({ ...environment, ARKENIVA_NATS_URL: 'nats://localhost:4222' }),
  );
  assert.throws(() =>
    sharedFixtureConfiguration({
      ...environment,
      ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL: environment.ARKENIVA_NATS_URL,
    }),
  );
  const altered = new URL(environment.ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL);
  altered.password = 'different';
  assert.throws(() =>
    sharedFixtureConfiguration({
      ...environment,
      ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL: altered.href,
    }),
  );
});

test('Finite shared artifacts cannot promote themselves to measured release acceptance', () => {
  const value = sharedMetadata({ mode: 'STANDARD' }, { measured: true, releaseGate: true });
  assert.equal(value.measured, false);
  assert.equal(value.releaseGate, false);
  assert.equal(value.timed, false);
  assert.equal(value.percentiles, null);
  assert.equal(value.throughput, null);
  assert.equal(value.rssStatistics, null);
  assert.equal(value.mode, 'STANDARD');
});

test('Owned raw/empty OTLP/rotation artifacts receive exact canonical sidecars before final acceptance', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-evidence-'));
  try {
    await writeFile(join(directory, 'delivery.jsonl'), '{"elapsedMs":1}\n', { mode: 0o600 });
    await writeFile(join(directory, 'otlp.jsonl'), '', { mode: 0o600 });
    await writeFile(join(directory, 'usage.jsonl.1'), '{"record":1}\n', { mode: 0o600 });
    await writeFile(join(directory, 'pod-0-retired.json'), '{"timed":true}\n', { mode: 0o600 });
    const metadata = {
        mode: 'FRAMEWORK',
        gitSha: 'a'.repeat(40),
        nodeVersion: process.version,
        sourceFilesSha256: { fixture: 'b'.repeat(64) },
        startedAt: new Date().toISOString(),
        hardware: { quotas: null },
        loadProfile: { kind: 'finite' },
        environmentVersions: { node: process.version, brokerServerVersion: null },
      },
      captured = await captureSharedArtifacts(directory, metadata, []);
    assert.equal(captured.members.length, 4);
    for (const member of captured.members) {
      const bytes = await readFile(join(directory, member.file)),
        sidecar = JSON.parse(
          await readFile(join(directory, member.file + '.metadata.json'), 'utf8'),
        );
      assert.equal(member.sha256, createHash('sha256').update(bytes).digest('hex'));
      assert.equal(sidecar.artifact.sha256, member.sha256);
      assert.equal(sidecar.measured, false);
      assert.equal(sidecar.releaseGate, false);
      assert.equal(sidecar.status, 'UNVERIFIED');
      assert.equal(sidecar.timed, ['delivery.jsonl', 'pod-0-retired.json'].includes(member.file));
      assert.deepEqual(sidecar.sourceFilesSha256, metadata.sourceFilesSha256);
    }
    const report = await saveSharedReport(
      directory,
      metadata,
      {
        status: 'FUNCTIONAL_PROBE',
        verified: true,
        sampleCount: 1,
        timed: true,
        artifacts: captured,
      },
      [],
    );
    assert.equal(report.measured, false);
    assert.equal(report.sampleCount, 1);
    assert.ok((await readdir(directory)).includes('report.json.metadata.json'));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Private output spanning read chunks is refused before an acceptance report is written', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-privacy-')),
    canary = 'owned-private-output-sentinel';
  try {
    await writeFile(join(directory, 'delivery.jsonl'), 'x'.repeat(16375) + canary + '\n', {
      mode: 0o600,
    });
    await assert.rejects(captureSharedArtifacts(directory, {}, [canary]));
    assert.equal((await readdir(directory)).includes('report.json'), false);
    await assert.rejects(saveSharedReport(directory, {}, { private: canary }, [canary]));
    assert.equal((await readdir(directory)).includes('report.json'), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Artifact enumeration rejects symlinks instead of following a foreign file', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-symlink-'));
  try {
    await writeFile(join(directory, 'target.json'), '{}\n', { mode: 0o600 });
    await symlink(join(directory, 'target.json'), join(directory, 'alias.json'));
    await assert.rejects(captureSharedArtifacts(directory, {}, []));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('A decoded NATS prefix alone cannot escape private artifact checks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-prefix-')),
    brokerUrl = configuration().ARKENIVA_NATS_URL,
    url = new URL(brokerUrl);
  url.searchParams.set('prefix', 'owned.private.namespace.');
  try {
    const values = sharedPrivateValues({ brokerUrl: url.href });
    await writeFile(
      join(directory, 'delivery.jsonl'),
      JSON.stringify({ subject: url.searchParams.get('prefix') }) + '\n',
      { mode: 0o600 },
    );
    await assert.rejects(captureSharedArtifacts(directory, {}, values));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('A private multibyte character split across native read chunks remains detectable', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-unicode-')),
    canary = 'é-private-shared-prefix';
  try {
    const bytes = Buffer.concat([Buffer.alloc(16383, 120), Buffer.from(canary + '\n')]);
    await writeFile(join(directory, 'delivery.jsonl'), bytes, { mode: 0o600 });
    await assert.rejects(captureSharedArtifacts(directory, {}, [canary]));
    const scanner = sharedPrivacyScanner([canary]);
    scanner.write(bytes.subarray(0, 16384));
    assert.throws(() => scanner.write(bytes.subarray(16384)));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('An encoded user-info relay URL remains private when its host, port and query representation differ', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-relay-url-')),
    url = new URL(configuration().ARKENIVA_NATS_URL);
  url.username = 'owned%2Dactor';
  url.password = 'private%2Dpassword';
  try {
    const values = sharedPrivateValues({ brokerUrl: url.href });
    assert.ok(values.includes('owned-actor') && values.includes('owned%2Dactor'));
    const relay = url.protocol + '//' + url.username + ':' + url.password + '@127.0.0.1:20000';
    await writeFile(join(directory, 'delivery.jsonl'), JSON.stringify({ endpoint: relay }) + '\n', {
      mode: 0o600,
    });
    await assert.rejects(captureSharedArtifacts(directory, {}, values));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('A truncated UTF8 artifact fails instead of silently replacing its final byte', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-shared-invalid-utf8-'));
  try {
    await writeFile(join(directory, 'delivery.jsonl'), Buffer.from([0xc3]), { mode: 0o600 });
    await assert.rejects(captureSharedArtifacts(directory, {}, []));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Production fixture port selection retires its real listener before return and after post-bind failure', async () => {
  const original = net.createServer;
  let listener, selected;
  const bindAgain = async (port) => {
    const probe = original();
    try {
      await new Promise((resolve, reject) => {
        probe.once('error', reject);
        probe.listen({ host: '127.0.0.1', port, exclusive: true }, resolve);
      });
      assert.equal(probe.address().port, port);
    } finally {
      await new Promise((resolve, reject) =>
        probe.close((error) => (error ? reject(error) : resolve())),
      );
    }
  };
  try {
    for (const failAfterBind of [false, true]) {
      selected = undefined;
      net.createServer = function (...args) {
        listener = Reflect.apply(original, this, args);
        const address = listener.address;
        listener.once('listening', () => {
          selected = Reflect.apply(address, listener, []).port;
        });
        if (failAfterBind)
          listener.address = () => {
            throw Object.assign(new Error('Owned post-bind failure'), { code: 'EIO' });
          };
        return listener;
      };
      syncBuiltinESMExports();
      if (failAfterBind)
        await assert.rejects(selectSharedProductionPort('127.0.0.1'), { code: 'EIO' });
      else assert.equal(await selectSharedProductionPort('127.0.0.1'), selected);
      assert.ok(Number.isSafeInteger(selected) && selected > 0);
      assert.equal(listener.listening, false);
      await bindAgain(selected);
    }
  } finally {
    net.createServer = original;
    syncBuiltinESMExports();
    if (listener?.listening) await new Promise((resolve) => listener.close(resolve));
  }
});
