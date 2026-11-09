// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { rootCertificates } from 'node:tls';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

for (const sustained of [false, true])
  test(
    `A rejected initial certificate export aborts ${sustained ? 'sustained' : 'legacy'} parsing before trust-provider work`,
    { timeout: 15000 },
    async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-x509-rejected-export-'));
      // Use public DER from Node's bundled trust store; no private fixture key is needed.
      const der = new X509Certificate(rootCertificates[0]).raw,
        fixture = { leafDer: Buffer.from(der), rootDer: Buffer.from(der) },
        messages = [];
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
        const collector = 'http://127.0.0.1:' + receiver.address().port;
        let noise = 0;
        const code = await new Promise((resolve, reject) => {
          child = fork(fileURLToPath(new URL('../x509-worker.mjs', import.meta.url)), [], {
            execArgv: [],
            serialization: 'advanced',
            stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
            env: {
              ARKENIVA_X509_BENCH_WORKER: JSON.stringify({
                mode: 'STANDARD',
                collector,
                ...(sustained
                  ? {
                      sustained: {
                        measured: false,
                        operation: 'parse',
                        rate: 5,
                        output: directory,
                      },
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
            // Keep only protocol state, never a certificate or comparison corpus.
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
        assert.deepEqual(messages, [{ type: 'ready' }, { type: 'failed', stage: 'parse' }]);
      } finally {
        if (child && child.exitCode === null && child.signalCode === null) {
          const exited = once(child, 'exit');
          child.kill('SIGKILL');
          await exited;
        }
        receiver.closeAllConnections();
        await new Promise((resolve) => receiver.close(resolve));
        await rm(directory, { recursive: true, force: true });
      }
    },
  );
