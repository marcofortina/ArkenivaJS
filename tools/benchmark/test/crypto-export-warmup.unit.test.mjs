// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { nativeCryptoOperations } from '../crypto-native.mjs';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

for (const sustained of [false, true])
  test(
    `A rejected first SDK export aborts ${sustained ? 'sustained' : 'legacy'} crypto warmup before measurement`,
    { timeout: 15000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-crypto-rejected-export-'));
      const ed = generateKeyPairSync('ed25519'),
        ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const fixture = {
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
      };
      const operations = nativeCryptoOperations(
        { get: async (reference) => fixture.values.get(reference) },
        fixture,
      );
      fixture.envelope = await operations.encrypt();
      fixture.mac = await operations.hmac();
      fixture.edSignature = await operations.signEd25519();
      fixture.ecSignature = await operations.signP256();
      let requests = 0,
        child;
      const receiver = createServer((request, response) => {
        requests++;
        request.resume();
        response.writeHead(400);
        response.end();
      });
      try {
        receiver.listen(0, '127.0.0.1');
        await once(receiver, 'listening');
        const collector = 'http://127.0.0.1:' + receiver.address().port,
          messages = [];
        let noise = 0;
        const code = await new Promise((resolve, reject) => {
          child = fork(fileURLToPath(new URL('../crypto-worker.mjs', import.meta.url)), [], {
            execArgv: [],
            serialization: 'advanced',
            stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
            env: {
              ARKENIVA_CRYPTO_BENCH_WORKER: JSON.stringify({
                mode: 'STANDARD',
                collector,
                ...(sustained
                  ? {
                      sustained: { measured: false, operation: 'hmac', rate: 5, output: directory },
                    }
                  : {}),
              }),
            },
            timeout: 12000,
          });
          for (const stream of [child.stdout, child.stderr])
            stream.on('data', (bytes) => {
              noise += bytes.length;
            });
          child.on('message', (message) => {
            messages.push({
              type: message.type,
              ...(message.stage ? { stage: message.stage } : {}),
            });
            if (message.type === 'ready') child.send({ type: 'initialize', fixture });
          });
          child.once('error', reject);
          child.once('exit', resolve);
        });
        assert.equal(code, 1);
        assert.equal(noise, 0);
        assert.ok(requests > 0);
        assert.deepEqual(messages, [
          { type: 'ready' },
          { type: 'failed', stage: sustained ? 'hmac' : 'encrypt' },
        ]);
      } finally {
        if (child && child.exitCode === null && child.signalCode === null) {
          const exited = once(child, 'exit');
          child.kill('SIGKILL');
          await exited;
        }
        receiver.closeAllConnections();
        await new Promise((resolve) => receiver.close(resolve));
        for (const value of fixture.values.values()) value.bytes.fill(0);
        for (const field of ['input', 'aad', 'mac', 'edSignature', 'ecSignature'])
          fixture[field].fill(0);
        for (const field of ['nonce', 'ciphertext', 'tag']) fixture.envelope[field].fill(0);
        await rm(directory, { recursive: true, force: true });
      }
    },
  );
