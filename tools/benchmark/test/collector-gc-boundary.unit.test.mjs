// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fork } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { nativeCryptoOperations } from '../crypto-native.mjs';
import { createCertificateFixture } from '../../../examples/certificates/dist/trust-fixture.js';
import {
  application,
  fixtureSettings,
  grant,
} from '../../../packages/security-apikey/dist-test/unit/fixture.js';

async function credentialFixture() {
  const model = fixtureSettings(),
    app = await application(model.settings);
  try {
    const issued = await app.keys.issue(model.owner, grant());
    const providers = new Map();
    for (const name of [
      'read',
      'claimOnce',
      'compareAndSet',
      'atomicBatch',
      'listByOwner',
      'bumpOwnerEpoch',
      'currentOwnerEpoch',
    ])
      providers.set('store.' + name, model.store[name].bind(model.store));
    for (const name of ['digest', 'verify'])
      providers.set('hmac.' + name, model.settings.hmac[name].bind(model.settings.hmac));
    providers.set(
      'authority.require',
      model.settings.authority.require.bind(model.settings.authority),
    );
    return {
      fixture: {
        token: issued.value,
        keyId: issued.id,
        subject: model.owner,
        keyRef: model.settings.hmacKeyRef,
        context: {},
      },
      async reply(message) {
        assert.equal(message.type, 'rpc');
        const provider = providers.get(message.method);
        assert.ok(provider);
        return { type: 'rpc-result', id: message.id, result: await provider(...message.args) };
      },
      close: () => app.app.stop(),
    };
  } catch (error) {
    await app.app.stop();
    throw error;
  }
}
async function cryptographyFixture() {
  const ed = generateKeyPairSync('ed25519'),
    ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
    fixture = {
      input: randomBytes(1024),
      aad: randomBytes(32),
      edPublicKey: ed.publicKey.export({ format: 'der', type: 'spki' }),
      ecPublicKey: ec.publicKey.export({ format: 'der', type: 'spki' }),
      values: new Map([
        ['encryption', { bytes: randomBytes(32), keyVersion: randomUUID() }],
        ['hmac', { bytes: randomBytes(32), keyVersion: randomUUID() }],
        [
          'ed',
          {
            bytes: ed.privateKey.export({ format: 'der', type: 'pkcs8' }),
            keyVersion: randomUUID(),
          },
        ],
        [
          'ec',
          {
            bytes: ec.privateKey.export({ format: 'der', type: 'pkcs8' }),
            keyVersion: randomUUID(),
          },
        ],
      ]),
    },
    native = nativeCryptoOperations(
      { get: async (reference) => fixture.values.get(reference) },
      fixture,
    );
  fixture.envelope = await native.encrypt();
  fixture.mac = await native.hmac();
  fixture.edSignature = await native.signEd25519();
  fixture.ecSignature = await native.signP256();
  return {
    fixture,
    close() {
      for (const value of fixture.values.values()) value.bytes.fill(0);
      for (const value of [
        fixture.input,
        fixture.aad,
        fixture.mac,
        fixture.edSignature,
        fixture.ecSignature,
      ])
        value.fill(0);
    },
  };
}
async function certificateFixture() {
  const backend = await createCertificateFixture({ testOnly: true });
  return {
    fixture: { leafDer: Buffer.from(backend.leafDer), rootDer: Buffer.from(backend.rootDer) },
    async reply(message) {
      assert.equal(message.type, 'trust-request');
      const controller = new AbortController();
      try {
        const identity = await backend.provider.verifyChainAndRevocation(message.input, {
          signal: controller.signal,
          timeoutMs: 1000,
        });
        return { type: 'trust-result', id: message.id, identity };
      } finally {
        controller.abort();
      }
    },
    close: () => backend.close(),
  };
}
const fixtures = {
  apikey: credentialFixture,
  crypto: cryptographyFixture,
  x509: certificateFixture,
};

async function collect(name, fault, certificateField = 'rootDer') {
  const backend = await fixtures[name](),
    tasks = new Set();
  let child,
    timer,
    output = 0,
    result,
    failure,
    closed;
  try {
    if (fault === 'setup' && name === 'crypto') {
      const key = backend.fixture.values.get('encryption');
      key.bytes.fill(0);
      key.bytes = Buffer.alloc(1);
    } else if (fault === 'setup' && name === 'x509')
      backend.fixture[certificateField] = Buffer.from('invalid-owned-certificate');
    const code = await new Promise((resolve, reject) => {
      child = fork(new URL('../' + name + '-worker.mjs', import.meta.url), [], {
        execArgv: [
          '--expose-gc',
          '--max-old-space-size=256',
          '--import',
          fileURLToPath(new URL('./fixtures/collector-gc-preload.mjs', import.meta.url)),
        ],
        env: {
          LANG: 'C.UTF-8',
          TZ: 'UTC',
          NODE_ENV: 'test',
          ['ARKENIVA_' + name.toUpperCase() + '_BENCH_WORKER']: JSON.stringify({
            mode: 'FRAMEWORK',
          }),
          ...(fault ? { ARKENIVA_COLLECTOR_GC_FAULT: fault } : {}),
        },
        serialization: 'advanced',
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      });
      timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('The owned collector GC fixture exceeded its deadline'));
      }, 45000);
      for (const stream of [child.stdout, child.stderr])
        stream.on('data', (bytes) => {
          output += bytes.length;
          if (output > 65536) child.kill('SIGKILL');
        });
      child.on('message', (message) => {
        if (message.type === 'ready') {
          // Mirror the API key controller's private IPC handshake for every fault path.
          const comparisonKey = name === 'apikey' ? randomBytes(32) : undefined;
          child.send(
            {
              type: 'initialize',
              fixture: backend.fixture,
              ...(comparisonKey ? { comparisonKey } : {}),
            },
            (error) => {
              comparisonKey?.fill(0);
              if (error) reject(error);
            },
          );
        } else if (message.type === 'result') result = message;
        else if (message.type === 'failed') failure = message;
        else if (message.type === 'gc-boundary-closed') closed = message;
        else if (['rpc', 'trust-request'].includes(message.type)) {
          const task = Promise.resolve()
            .then(() => {
              if (fault === 'setup' && name === 'apikey')
                throw new Error('The owned credential provider failed during setup');
              return backend.reply(message);
            })
            .then(
              (reply) => {
                if (child.connected) child.send(reply);
              },
              () => {
                if (child.connected)
                  child.send({
                    type: message.type === 'rpc' ? 'rpc-result' : 'trust-result',
                    id: message.id,
                    failed: true,
                    error: true,
                  });
              },
            );
          tasks.add(task);
          void task.finally(() => tasks.delete(task));
        } else if (message.type !== 'cancel')
          reject(new Error('The collector emitted an unexpected IPC message'));
      });
      child.once('error', reject);
      child.once('close', resolve);
    });
    assert.equal(output, 0, 'The collector fixture must not emit private fixture data');
    assert.equal(closed?.observerDisconnects, 1);
    if (fault) {
      assert.equal(code, 1);
      assert.equal(result, undefined);
      assert.equal(failure?.stage, fault === 'setup' ? 'setup' : 'flush');
      return;
    }
    assert.equal(code, 0);
    assert.equal(failure, undefined);
    assert.ok(result?.gcBoundaryProof);
    const report = result.report,
      proof = result.gcBoundaryProof,
      quality = report.gcDelivery;
    assert.equal(proof.drainInjected, true);
    assert.ok(
      proof.contained.length >= 1,
      'The final forced collection must be independently observed inside the window',
    );
    assert.ok(
      proof.outside.length >= 1,
      'The post-window collection must be independently observed',
    );
    assert.equal(report.gc.observedCount, proof.contained.length);
    assert.equal(
      report.gc.observedDurationMs,
      proof.contained.reduce((sum, entry) => sum + entry.duration, 0),
    );
    assert.ok(quality.inWindowEntriesDeliveredAfterEnd >= 1);
    assert.ok(Number.isFinite(proof.referenceFrozenAt));
    assert.ok(proof.referenceFrozenAt >= quality.windowEndMs);
    assert.ok(quality.excludedAfterWindow >= proof.outside.length);
    assert.equal(quality.drainedEventLoopTurns, 2);
    assert.equal(quality.observerDisconnected, true);
    assert.equal(quality.invalidEntries, 0);
    assert.equal(quality.windowEndMs - quality.windowStartMs, report.elapsedMs);
    assert.deepEqual(report.cpuDeltaMicros, proof.frozenCpu);
    assert.deepEqual(report.eventLoopUtilization, proof.frozenElu);
    assert.equal(report.memory.finalRssBytes, proof.frozenMemory.rss);
    assert.equal(report.memory.finalHeapBytes, proof.frozenMemory.heapUsed);
    assert.ok(quality.windowEndMs <= proof.drainStartedMs);
    assert.ok(proof.outsideSpentCpu.user + proof.outsideSpentCpu.system >= 20000);
    assert.equal(proof.outsideAllocationBytes, 128 * 1048576);
    assert.ok(report.memory.peakRssBytes < proof.outsideRss);
    for (const record of report.records ?? [report.record]) {
      assert.equal(record.offeredOperations, 50);
      assert.equal(record.warmupOperations, 5);
      assert.equal(record.errors, 0);
    }
  } finally {
    clearTimeout(timer);
    if (child && child.exitCode === null && child.signalCode === null) {
      const ended = new Promise((resolve) => child.once('close', resolve));
      child.kill('SIGKILL');
      await ended;
    }
    await Promise.allSettled(tasks);
    await backend.close();
  }
}
test(
  'The actual x509 collector closes once without output after malformed leaf setup',
  { timeout: 60000 },
  () => collect('x509', 'setup', 'leafDer'),
);
for (const name of Object.keys(fixtures)) {
  test(
    'The actual ' + name + ' collector retains final GC and excludes post-window resources',
    { timeout: 60000 },
    () => collect(name),
  );
  test(
    'The actual ' + name + ' collector closes its GC observer once after a flush boundary failure',
    { timeout: 60000 },
    () => collect(name, 'flush'),
  );
  test(
    'The actual ' + name + ' collector closes its GC observer once after adapter setup fails',
    { timeout: 60000 },
    () => collect(name, 'setup'),
  );
}
