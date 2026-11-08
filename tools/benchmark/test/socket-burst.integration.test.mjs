// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import net from 'node:net';
import tls from 'node:tls';
import { mkdtemp, lstat, rm, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { KitError, createApplication } from '@arkenivajs/core';
import { socketPlugin, SOCKET_CAPABILITY } from '@arkenivajs/socket';
import { createHttpTlsFixture } from '../http-tls.mjs';

const capacity = 64,
  attempts = 128;

/** Observe bounded ownership transitions without retrying connections or application work. */
async function waitForState(check, failures) {
  const deadline = performance.now() + 5000;
  do {
    if (failures.length) throw failures[0];
    if (await check()) return;
    await delay(5);
  } while (performance.now() < deadline);
  throw new Error('The owned socket burst did not reach its expected state before the deadline');
}

for (const kind of ['tcp', 'unix', 'tls'])
  test(
    `${kind} admits 64 of 128 native peers, rejects excess work and recovers the listener`,
    { timeout: 30000, skip: process.env.ARKENIVA_SOCKET_BURST_DISPOSABLE !== '1' },
    async (t) => {
      const app = await createApplication({
        service: { name: 'socket-admission-burst', version: '1.0.0', environment: 'test' },
        plugins: [socketPlugin()],
      });
      const clients = [],
        failures = [],
        ids = new Set();
      let release,
        directory,
        path,
        identity,
        trustedCertificate,
        listener,
        activeHandlers = 0,
        peakHandlers = 0,
        enteredHandlers = 0,
        shutdownPhase = false,
        shutdownHandlersReleased = 0;
      const gate = new Promise((resolve) => {
        release = resolve;
      });
      const connect = (index) => {
        const payload = Buffer.alloc(4);
        payload.writeUInt32BE(index);
        const socket =
          kind === 'tls'
            ? tls.connect({
                host: '127.0.0.1',
                port: listener.boundAddress.network.port,
                servername: 'localhost',
                ca: trustedCertificate,
                rejectUnauthorized: true,
                minVersion: 'TLSv1.3',
                maxVersion: 'TLSv1.3',
              })
            : net.createConnection(
                kind === 'tcp'
                  ? { host: '127.0.0.1', port: listener.boundAddress.network.port }
                  : { path },
              );
        const record = { socket, payload, errors: [], chunks: [], bytes: 0, closed: false };
        record.done = new Promise((resolve) =>
          socket.once('close', () => {
            record.closed = true;
            resolve();
          }),
        );
        socket.on('error', (error) => record.errors.push(error.code));
        socket.on('data', (chunk) => {
          record.bytes += chunk.length;
          if (record.bytes > payload.length) {
            record.invalid = true;
            socket.destroy();
          } else record.chunks.push(Buffer.from(chunk));
        });
        socket.once(kind === 'tls' ? 'secureConnect' : 'connect', () => {
          if (kind === 'tls') {
            record.verifiedTls = socket.authorized && socket.getProtocol() === 'TLSv1.3';
            record.resumed = socket.isSessionReused();
          }
          socket.end(payload);
        });
        clients.push(record);
        return record;
      };
      try {
        await app.start();
        const service = app.resolve(SOCKET_CAPABILITY),
          handler = async (peer) => {
            activeHandlers++;
            enteredHandlers++;
            peakHandlers = Math.max(peakHandlers, activeHandlers);
            try {
              const chunks = [];
              let bytes = 0;
              for await (const chunk of peer.chunks()) {
                bytes += chunk.length;
                assert.ok(bytes <= 4);
                chunks.push(Buffer.from(chunk));
              }
              const payload = Buffer.concat(chunks);
              assert.equal(payload.length, 4);
              const id = payload.readUInt32BE();
              assert.ok(id < attempts + capacity + 1 && !ids.has(id));
              ids.add(id);
              await gate;
              if (shutdownPhase) {
                if (!peer.signal.aborted)
                  await new Promise((resolve) =>
                    peer.signal.addEventListener('abort', resolve, { once: true }),
                  );
                shutdownHandlersReleased++;
                return;
              }
              await peer.send(payload);
              await peer.end();
            } catch (error) {
              failures.push(error);
              throw error;
            } finally {
              activeHandlers--;
            }
          };
        const limits = {
          name: 'owned-burst',
          maxConnections: capacity,
          idleTimeoutMs: 10000,
          maxPendingWriteBytes: 1024,
          shutdownTimeoutMs: 1000,
        };
        if (kind === 'unix') {
          // A short private path also works when the controller's report directory is deeply nested.
          directory = await mkdtemp('/tmp/ak-burst-');
          path = join(directory, 'listener.sock');
          listener = service.createUnixServer({ ...limits, path, mode: 0o600 }, handler);
        } else if (kind === 'tls') {
          identity = await createHttpTlsFixture();
          trustedCertificate = await readFile(identity.certificateFile);
          listener = service.createTlsServer(
            {
              ...limits,
              port: 0,
              tls: {
                certificateFile: identity.certificateFile,
                privateKeyFile: identity.privateKeyFile,
                minVersion: 'TLSv1.3',
              },
            },
            handler,
          );
        } else listener = service.createTcpServer({ ...limits, port: 0 }, handler);
        await listener.start();
        if (kind === 'unix') {
          const info = await lstat(path);
          assert.ok(info.isSocket());
          assert.equal(info.mode & 0o777, 0o600);
          if (process.getuid) assert.equal(info.uid, process.getuid());
        }
        for (let index = 0; index < attempts; index++) connect(index);
        await waitForState(
          () =>
            enteredHandlers === capacity &&
            ids.size === capacity &&
            listener.stats().rejectedConnections === attempts - capacity &&
            listener.stats().errors === (kind === 'tls' ? attempts - capacity : 0) &&
            clients.filter((record) => record.closed).length === attempts - capacity,
          failures,
        );
        const held = listener.stats();
        assert.equal(activeHandlers, capacity);
        assert.equal(peakHandlers, capacity);
        assert.equal(held.acceptedConnections, capacity);
        assert.equal(held.activeConnections, capacity);
        assert.equal(held.receivedApplicationBytes, capacity * 4);
        assert.equal(held.sentApplicationBytes, 0);
        // Node emits one tlsClientError for each socket deliberately refused before handshake completion.
        assert.equal(held.errors, kind === 'tls' ? attempts - capacity : 0);
        assert.ok([...ids].every((id) => id < attempts));
        release();
        await waitForState(
          () =>
            clients.every((record) => record.closed) && listener.stats().activeConnections === 0,
          failures,
        );
        await Promise.all(clients.map((record) => record.done));
        const delivered = clients.filter((record) => record.bytes > 0);
        assert.equal(delivered.length, capacity);
        for (const record of clients) {
          assert.equal(record.invalid, undefined);
          if (record.bytes) {
            assert.deepEqual(Buffer.concat(record.chunks), record.payload);
            assert.deepEqual(record.errors, []);
            assert.equal(ids.has(record.payload.readUInt32BE()), true);
            if (kind === 'tls') {
              assert.equal(record.verifiedTls, true);
              assert.equal(record.resumed, false);
            }
          } else {
            assert.equal(ids.has(record.payload.readUInt32BE()), false);
            assert.ok(
              record.errors.every((code) =>
                ['ECONNRESET', 'EPIPE', 'ERR_STREAM_DESTROYED'].includes(code),
              ),
            );
          }
        }
        const recovery = connect(attempts);
        await waitForState(
          () => recovery.closed && listener.stats().activeConnections === 0,
          failures,
        );
        await recovery.done;
        assert.equal(recovery.bytes, 4);
        assert.equal(recovery.invalid, undefined);
        assert.deepEqual(Buffer.concat(recovery.chunks), recovery.payload);
        assert.deepEqual(recovery.errors, []);
        if (kind === 'tls') {
          assert.equal(recovery.verifiedTls, true);
          assert.equal(recovery.resumed, false);
        }
        assert.equal(enteredHandlers, capacity + 1);
        assert.equal(activeHandlers, 0);
        assert.equal(ids.size, capacity + 1);
        const final = listener.stats(),
          retiredBinding = listener.boundAddress;
        assert.equal(final.acceptedConnections, capacity + 1);
        assert.equal(final.rejectedConnections, attempts - capacity);
        assert.equal(final.receivedApplicationBytes, (capacity + 1) * 4);
        assert.equal(final.sentApplicationBytes, (capacity + 1) * 4);
        assert.equal(final.errors, kind === 'tls' ? attempts - capacity : 0);

        // Keep a second set of peers active until the real shutdown deadline forces native closure.
        shutdownPhase = true;
        const shutdownClients = Array.from({ length: capacity }, (_value, index) =>
          connect(attempts + 1 + index),
        );
        await waitForState(
          () =>
            activeHandlers === capacity &&
            ids.size === capacity * 2 + 1 &&
            listener.stats().activeConnections === capacity,
          failures,
        );
        const stopBegan = performance.now(),
          stopping = listener.stop({ timeoutMs: 50 });
        void stopping.catch(() => undefined);
        assert.equal(listener.state, 'DRAINING');
        assert.equal(listener.stop({ timeoutMs: 50 }), stopping);
        await assert.rejects(
          listener.start(),
          (error) => error instanceof KitError && error.code === 'EK_SOCKET_STATE',
        );
        await assert.rejects(
          stopping,
          (error) => error instanceof KitError && error.code === 'EK_TIMEOUT',
        );
        const shutdownElapsedMs = performance.now() - stopBegan;
        assert.ok(shutdownElapsedMs > 0 && shutdownElapsedMs < 5000);
        await waitForState(
          () =>
            shutdownClients.every((record) => record.closed) &&
            shutdownHandlersReleased === capacity &&
            activeHandlers === 0 &&
            listener.stats().activeConnections === 0,
          failures,
        );
        for (const record of shutdownClients) {
          await record.done;
          assert.equal(record.bytes, 0);
          assert.ok(
            record.errors.every((code) =>
              ['ECONNRESET', 'EPIPE', 'ERR_STREAM_DESTROYED'].includes(code),
            ),
          );
          if (kind === 'tls') {
            assert.equal(record.verifiedTls, true);
            assert.equal(record.resumed, false);
          }
        }
        const afterShutdown = listener.stats();
        assert.equal(afterShutdown.state, 'CLOSED');
        assert.equal(afterShutdown.acceptedConnections, capacity * 2 + 1);
        assert.equal(afterShutdown.receivedApplicationBytes, (capacity * 2 + 1) * 4);
        assert.equal(afterShutdown.sentApplicationBytes, final.sentApplicationBytes);
        assert.equal(afterShutdown.rejectedConnections, final.rejectedConnections);
        assert.equal(afterShutdown.errors, final.errors);
        await listener.stop();
        if (kind === 'unix')
          await waitForState(async () => {
            try {
              await lstat(path);
              return false;
            } catch (error) {
              if (error.code === 'ENOENT') return true;
              throw error;
            }
          }, failures);

        const replacementHandler = async (peer) => {
            for await (const chunk of peer.chunks()) await peer.send(chunk);
            await peer.end();
          },
          replacementOptions = { ...limits, name: 'owned-replacement' };
        if (kind === 'unix') {
          listener = service.createUnixServer(
            { ...replacementOptions, path, mode: 0o600 },
            replacementHandler,
          );
        } else if (kind === 'tls')
          listener = service.createTlsServer(
            {
              ...replacementOptions,
              port: retiredBinding.network.port,
              tls: {
                certificateFile: identity.certificateFile,
                privateKeyFile: identity.privateKeyFile,
                minVersion: 'TLSv1.3',
              },
            },
            replacementHandler,
          );
        else
          listener = service.createTcpServer(
            { ...replacementOptions, port: retiredBinding.network.port },
            replacementHandler,
          );
        await listener.start();
        assert.deepEqual(listener.boundAddress, retiredBinding);
        const replacement = connect(attempts + capacity + 1);
        await waitForState(
          () => replacement.closed && listener.stats().activeConnections === 0,
          failures,
        );
        await replacement.done;
        assert.equal(replacement.bytes, 4);
        assert.equal(replacement.invalid, undefined);
        assert.deepEqual(Buffer.concat(replacement.chunks), replacement.payload);
        assert.deepEqual(replacement.errors, []);
        if (kind === 'tls') {
          assert.equal(replacement.verifiedTls, true);
          assert.equal(replacement.resumed, false);
        }
        const replacementStats = listener.stats();
        assert.equal(replacementStats.acceptedConnections, 1);
        assert.equal(replacementStats.receivedApplicationBytes, 4);
        assert.equal(replacementStats.sentApplicationBytes, 4);
        assert.equal(replacementStats.errors, 0);
        await listener.stop();
        assert.equal(listener.state, 'CLOSED');
        if (kind === 'unix') await assert.rejects(lstat(path), { code: 'ENOENT' });
        t.diagnostic(
          JSON.stringify({
            kind,
            attemptedConnections: attempts,
            heldActiveConnections: capacity,
            peakHandlers,
            acceptedIncludingRecovery: final.acceptedConnections,
            rejectedConnections: final.rejectedConnections,
            receivedApplicationBytes: final.receivedApplicationBytes,
            sentApplicationBytes: final.sentApplicationBytes,
            nativeClientClosures: clients.length,
            ...(kind === 'tls'
              ? {
                  verifiedTls13Handshakes: clients.filter((record) => record.verifiedTls).length,
                  expectedRefusedHandshakeErrors: final.errors,
                  resumedHandshakes: 0,
                }
              : {}),
            recoveredListener: true,
            forcedShutdown: {
              activePeersBeforeStop: capacity,
              releasedHandlers: shutdownHandlersReleased,
              expectedTimeoutCode: 'EK_TIMEOUT',
              shutdownElapsedMs,
              state: afterShutdown.state,
              acceptedOriginalPeers: afterShutdown.acceptedConnections,
              receivedOriginalBytes: afterShutdown.receivedApplicationBytes,
              sentOriginalBytes: afterShutdown.sentApplicationBytes,
              replacementAcceptedPeers: replacementStats.acceptedConnections,
              replacementInputBytes: replacementStats.receivedApplicationBytes,
              replacementOutputBytes: replacementStats.sentApplicationBytes,
              reusedOriginalBinding: true,
            },
            releaseGate: false,
          }),
        );
      } finally {
        release();
        for (const record of clients) record.socket.destroy();
        await Promise.all(clients.map((record) => record.done));
        try {
          await app.stop({ timeoutMs: 1000 });
        } finally {
          try {
            await identity?.close();
          } finally {
            if (directory) await rm(directory, { recursive: true, force: true });
          }
        }
      }
    },
  );
