// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import net from 'node:net';
import tls from 'node:tls';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, lstat } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { KitError, createApplication } from '@arkenivajs/core';
import { socketPlugin, SOCKET_CAPABILITY } from '@arkenivajs/socket';
import { createHttpTlsFixture } from '../http-tls.mjs';

const largeBytes = 8 * 1024 * 1024;

async function waitForState(check, failures) {
  const deadline = performance.now() + 5000;
  do {
    if (failures.length) throw failures[0];
    if (check()) return;
    await delay(5);
  } while (performance.now() < deadline);
  throw new Error('The owned slow reader did not reach its expected state before the deadline');
}

for (const kind of ['tcp', 'unix', 'tls'])
  test(
    `${kind} bounds a pending 8MiB write while another native client remains healthy`,
    { timeout: 15000, skip: process.env.ARKENIVA_SOCKET_SLOW_READER_DISPOSABLE !== '1' },
    async (t) => {
      const failures = [],
        clients = [],
        payload = Buffer.alloc(largeBytes, 42),
        small = Buffer.from([8, 7, 6, 5]);
      const expectedDigest = createHash('sha256').update(payload).digest('hex');
      let app,
        identity,
        ca,
        directory,
        path,
        listener,
        pendingStarted = false,
        pendingFinished = false,
        excessRejected = false,
        handlers = 0,
        verifiedTls13Handshakes = 0;
      const connect = (slow) => {
        const socket =
          kind === 'tls'
            ? tls.connect({
                host: '127.0.0.1',
                port: listener.boundAddress.network.port,
                servername: 'localhost',
                ca,
                rejectUnauthorized: true,
                minVersion: 'TLSv1.3',
                maxVersion: 'TLSv1.3',
              })
            : net.createConnection(
                kind === 'unix'
                  ? { path }
                  : { host: '127.0.0.1', port: listener.boundAddress.network.port },
              );
        const record = {
          socket,
          closed: false,
          bytes: 0,
          errors: [],
          hash: createHash('sha256'),
          chunks: 0,
          pauseCount: 0,
          resumeTimer: undefined,
        };
        record.done = new Promise((resolve) =>
          socket.once('close', () => {
            clearTimeout(record.resumeTimer);
            record.closed = true;
            resolve();
          }),
        );
        socket.on('error', (error) => record.errors.push(error.code));
        socket.on('data', (chunk) => {
          record.bytes += chunk.length;
          record.chunks++;
          if (record.bytes > (slow ? largeBytes : small.length)) {
            failures.push(new Error('The owned stream exceeded its declared response bytes'));
            socket.destroy();
            return;
          }
          record.hash.update(chunk);
          if (slow) {
            socket.pause();
            record.pauseCount++;
            record.resumeTimer = setTimeout(() => socket.resume(), 1);
          }
        });
        if (slow) socket.pause();
        socket.once(kind === 'tls' ? 'secureConnect' : 'connect', () => {
          try {
            if (kind === 'tls') {
              assert.equal(socket.authorized, true);
              assert.equal(socket.getProtocol(), 'TLSv1.3');
              assert.equal(socket.isSessionReused(), false);
              verifiedTls13Handshakes++;
            }
            socket.end(Buffer.from([slow ? 1 : 2]));
          } catch (error) {
            failures.push(error);
            socket.destroy();
          }
        });
        clients.push(record);
        return record;
      };
      try {
        identity = kind === 'tls' ? await createHttpTlsFixture() : undefined;
        ca = identity && (await readFile(identity.certificateFile));
        app = await createApplication({
          service: { name: 'socket-slow-reader', version: '1.0.0', environment: 'test' },
          plugins: [socketPlugin()],
        });
        await app.start();
        const service = app.resolve(SOCKET_CAPABILITY),
          settings = {
            name: 'owned-slow-reader',
            maxConnections: 2,
            idleTimeoutMs: 10000,
            maxPendingWriteBytes: largeBytes,
            shutdownTimeoutMs: 5000,
          },
          handler = async (peer) => {
            handlers++;
            try {
              const chunks = [];
              let bytes = 0;
              for await (const chunk of peer.chunks()) {
                bytes += chunk.length;
                assert.ok(bytes <= 1);
                chunks.push(Buffer.from(chunk));
              }
              const request = Buffer.concat(chunks);
              assert.equal(request.length, 1);
              if (request[0] === 1) {
                const sending = peer.send(payload, { timeoutMs: 10000 });
                void sending.catch(() => undefined);
                pendingStarted = true;
                await assert.rejects(
                  peer.send(small),
                  (error) => error instanceof KitError && error.code === 'EK_SOCKET_CAPACITY',
                );
                excessRejected = true;
                await sending;
                pendingFinished = true;
              } else {
                assert.equal(request[0], 2);
                await peer.send(small);
              }
              await peer.end();
            } catch (error) {
              failures.push(error);
              throw error;
            }
          };
        if (kind === 'unix') {
          directory = await mkdtemp('/tmp/ak-slow-');
          path = join(directory, 'listener.sock');
          listener = service.createUnixServer({ ...settings, path, mode: 0o600 }, handler);
        } else if (kind === 'tls')
          listener = service.createTlsServer(
            {
              ...settings,
              port: 0,
              tls: {
                certificateFile: identity.certificateFile,
                privateKeyFile: identity.privateKeyFile,
                minVersion: 'TLSv1.3',
              },
            },
            handler,
          );
        else listener = service.createTcpServer({ ...settings, port: 0 }, handler);
        await listener.start();
        if (path) {
          const info = await lstat(path);
          assert.ok(info.isSocket());
          assert.equal(info.mode & 0o777, 0o600);
        }
        const slow = connect(true);
        await waitForState(() => pendingStarted && excessRejected, failures);
        assert.equal(slow.socket.readableFlowing, false);
        const holdStarted = performance.now();
        await delay(50);
        while (performance.now() - holdStarted < 50) await delay(1);
        const holdMs = performance.now() - holdStarted;
        assert.ok(holdMs >= 50);
        assert.equal(pendingFinished, false);
        assert.equal(slow.bytes, 0);
        const healthy = connect(false);
        await healthy.done;
        assert.equal(healthy.bytes, small.length);
        assert.deepEqual(healthy.errors, []);
        assert.equal(healthy.hash.digest('hex'), createHash('sha256').update(small).digest('hex'));
        assert.equal(pendingFinished, false);
        assert.equal(slow.closed, false);
        slow.socket.resume();
        await slow.done;
        await waitForState(
          () => pendingFinished && listener.stats().activeConnections === 0,
          failures,
        );
        assert.deepEqual(slow.errors, []);
        assert.equal(slow.bytes, largeBytes);
        assert.equal(slow.hash.digest('hex'), expectedDigest);
        assert.ok(slow.chunks > 1 && slow.pauseCount === slow.chunks);
        const stats = listener.stats();
        assert.equal(handlers, 2);
        assert.equal(stats.acceptedConnections, 2);
        assert.equal(stats.rejectedConnections, 0);
        assert.equal(stats.receivedApplicationBytes, 2);
        assert.equal(stats.sentApplicationBytes, largeBytes + small.length);
        assert.equal(stats.errors, 0);
        assert.deepEqual(failures, []);
        await listener.stop();
        assert.equal(listener.state, 'CLOSED');
        if (path) await assert.rejects(lstat(path), { code: 'ENOENT' });
        t.diagnostic(
          JSON.stringify({
            kind,
            boundedPendingWriteBytes: largeBytes,
            capacityRejectionsBeforeCopyToNativeWrite: 1,
            pendingDuringNativeReaderHoldMs: holdMs,
            healthyExchangeWhileLargeWritePending: true,
            slowReceivedBytes: slow.bytes,
            slowNativeChunks: slow.chunks,
            explicitReadPauses: slow.pauseCount,
            exactResponseDigest: true,
            applicationInputBytes: stats.receivedApplicationBytes,
            applicationOutputBytes: stats.sentApplicationBytes,
            verifiedTls13Handshakes,
            nativeClientClosures: clients.filter((client) => client.closed).length,
            activeOwnersAfterClose: stats.activeConnections,
            releaseGate: false,
          }),
        );
      } finally {
        for (const client of clients) {
          clearTimeout(client.resumeTimer);
          client.socket.destroy();
        }
        await Promise.all(clients.map((client) => client.done));
        try {
          await app?.stop({ timeoutMs: 1000 });
        } finally {
          try {
            await identity?.close();
          } finally {
            if (directory) await rm(directory, { recursive: true, force: true });
          }
        }
      }
      assert.ok(clients.every((client) => client.closed));
    },
  );
