// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { createServer as createTlsServer } from 'node:tls';
import { createSocket } from 'node:dgram';
import { fork } from 'node:child_process';
import { readFile, lstat, chmod } from 'node:fs/promises';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';

import { socketEchoCounts } from './socket-sustained.mjs';

const sampledEchoes = new WeakMap();

/** A distinct listener isolates sampled byte counters from the transport verification corpus. */
export async function prepareSocketEcho(service, fixture) {
  assert.equal(sampledEchoes.has(service), false);
  const counts = socketEchoCounts(fixture);
  const unix = fixture.sampleUnixEcho === true,
    tls = fixture.sampleTlsEcho === true,
    tcp64k = fixture.sampleTcp64kEcho === true,
    udp = fixture.sampleUdpEcho === true,
    path = unix ? join(fixture.directory, 'sampled-unix4096.sock') : undefined;
  assert.ok(Number(unix) + Number(tls) + Number(tcp64k) + Number(udp) <= 1);
  if (unix) await assert.rejects(lstat(path), { code: 'ENOENT' });
  const udpObservation = udp
    ? { received: 0, repliesCompleted: 0, errors: 0, active: 0, durations: [] }
    : undefined;
  const handle = service[
    unix
      ? 'createUnixServer'
      : tls
        ? 'createTlsServer'
        : udp
          ? 'createUdpServer'
          : 'createTcpServer'
  ](
    unix
      ? { name: 'sampled-unix4096', path, mode: 0o600 }
      : tls
        ? {
            name: 'sampled-tls64',
            host: '127.0.0.1',
            port: 0,
            tls: {
              certificateFile: fixture.certificateFile,
              privateKeyFile: fixture.privateKeyFile,
              minVersion: 'TLSv1.3',
            },
          }
        : udp
          ? { name: 'sampled-udp256', host: '127.0.0.1', port: 0, family: 'udp4' }
          : { name: tcp64k ? 'sampled-tcp65536' : 'sampled-tcp64', host: '127.0.0.1', port: 0 },
    udp
      ? async (datagram, server) => {
          const started = performance.now();
          udpObservation.received++;
          udpObservation.active++;
          try {
            assert.ok(udpObservation.received <= counts.total);
            assert.equal(datagram.bytes.length, 256);
            await server.reply(datagram, datagram.bytes);
            udpObservation.repliesCompleted++;
          } catch (cause) {
            udpObservation.errors++;
            throw cause;
          } finally {
            udpObservation.active--;
            if (udpObservation.durations.length < counts.maximumRetained)
              udpObservation.durations.push(performance.now() - started);
          }
        }
      : async (peer) => {
          for await (const bytes of peer.chunks()) await peer.send(bytes);
          await peer.end();
        },
  );
  try {
    const binding = await handle.start();
    let identity;
    if (unix) {
      identity = await lstat(path, { bigint: true });
      assert.equal(identity.isSocket(), true);
      assert.equal(identity.isSymbolicLink(), false);
      assert.equal(identity.uid, BigInt(process.getuid()));
      assert.equal(identity.mode & 0o777n, 0o600n);
    }
    sampledEchoes.set(service, {
      handle,
      counts,
      input: {
        kind: unix ? 'unix' : tls ? 'tls' : udp ? 'udp' : 'tcp',
        size: unix ? 4096 : tcp64k ? 65536 : udp ? 256 : 64,
        binding,
        marker: fixture.marker,
        ...(udp ? { sampleUdp: true } : {}),
        ...(tls
          ? {
              caFile: fixture.certificateFile,
              sampleTls: true,
              minimumTlsVersion: 'TLSv1.3',
            }
          : {}),
      },
      operation: unix
        ? 'unix4096IndependentClient'
        : tls
          ? 'tls64IndependentClient'
          : tcp64k
            ? 'tcp65536IndependentClient'
            : udp
              ? 'udp256IndependentClient'
              : 'tcp64IndependentClient',
      path,
      identity,
      udpObservation,
      results: [],
      active: false,
      closed: false,
    });
  } catch (cause) {
    await handle.stop();
    throw cause;
  }
}

export function socketEchoWorkload(service) {
  const state = sampledEchoes.get(service);
  assert.ok(state);
  return {
    async [state.operation]() {
      assert.equal(state.closed, false);
      assert.equal(state.active, false);
      assert.ok(state.results.length < state.counts.total);
      state.active = true;
      try {
        const result = await socketClient(state.input);
        state.results.push(result);
        return result;
      } finally {
        state.active = false;
      }
    },
  };
}

export async function completeSocketEcho(service, { measure, records }) {
  const state = sampledEchoes.get(service);
  try {
    if (!measure) {
      assert.equal(state, undefined);
      assert.deepEqual(records, []);
      return { sampledEchoes: 0, warmupEchoes: 0, checkedEchoes: 0 };
    }
    assert.ok(state);
    assert.equal(state.active, false);
    assert.equal(records.length, 1);
    const record = records[0];
    assert.equal(record.operation, state.operation);
    if (record.accepted === false) {
      await state.handle.stop();
      const stats = state.handle.stats();
      assert.equal(stats.state, 'CLOSED');
      if (state.identity) await assert.rejects(lstat(state.path), { code: 'ENOENT' });
      return {
        accepted: false,
        checkedEchoes: state.results.length,
        independentClientProcessesWaited: state.results.length,
        listenerClosed: true,
        acceptedConnections: stats.acceptedConnections,
        receivedApplicationBytes: stats.receivedApplicationBytes,
        sentApplicationBytes: stats.sentApplicationBytes,
      };
    }
    assert.equal(record.sampleCount, state.counts.measured);
    assert.equal(record.warmupIterations, state.counts.warmup);
    assert.equal(record.rawLatency.unit, 'milliseconds');
    assert.equal(record.rawLatency.values.length, state.counts.measured);
    assert.equal(state.results.length, state.counts.total);
    for (const result of state.results) {
      assert.equal(result.receivedBytes, state.input.size);
      assert.equal(result.byteIdentityVerified, true);
      assert.ok(Number.isFinite(result.firstByteMs) && result.firstByteMs >= 0);
      assert.ok(
        Number.isFinite(result.exchangeElapsedMs) && result.exchangeElapsedMs >= result.firstByteMs,
      );
      if (state.input.kind === 'udp') {
        assert.equal(result.udp.datagramsSent, 1);
        assert.equal(result.udp.repliesFromExpectedPeer, 1);
        assert.equal(result.udp.ignoredForeignDatagrams, 0);
        assert.equal(result.udp.peerTupleVerified, true);
      }
      if (state.input.kind === 'tls') {
        assert.equal(result.tls.protocol, 'TLSv1.3');
        assert.ok(typeof result.tls.cipher === 'string' && result.tls.cipher.length > 0);
        assert.equal(result.tls.authorized, true);
        assert.equal(result.tls.sessionReused, false);
        assert.equal(result.tls.certificateKeyType, 'ec');
        assert.equal(result.tls.certificateNamedCurve, 'prime256v1');
        assert.equal(result.tls.certificateKeyBits, 256);
        for (const name of [
          'tcpConnectElapsedMs',
          'handshakeElapsedMs',
          'firstByteFromConnectMs',
          'exchangeFromConnectMs',
          'payloadFirstByteMs',
          'payloadExchangeElapsedMs',
        ])
          assert.ok(Number.isFinite(result.tls[name]) && result.tls[name] >= 0);
        assert.ok(result.tls.firstByteFromConnectMs <= result.tls.exchangeFromConnectMs);
        assert.ok(result.tls.payloadFirstByteMs <= result.tls.payloadExchangeElapsedMs);
      }
    }
    if (state.identity) {
      const current = await lstat(state.path, { bigint: true });
      assert.equal(current.isSocket(), true);
      assert.equal(current.isSymbolicLink(), false);
      assert.equal(current.dev, state.identity.dev);
      assert.equal(current.ino, state.identity.ino);
      assert.equal(current.uid, state.identity.uid);
      assert.equal(current.mode & 0o777n, 0o600n);
    }
    await state.handle.stop();
    if (state.identity) await assert.rejects(lstat(state.path), { code: 'ENOENT' });
    const stats = state.handle.stats();
    assert.equal(stats.state, 'CLOSED');
    assert.equal(stats.acceptedConnections, state.input.kind === 'udp' ? 0 : state.counts.total);
    assert.equal(stats.receivedApplicationBytes, state.counts.total * state.input.size);
    assert.equal(stats.sentApplicationBytes, state.counts.total * state.input.size);
    if (state.udpObservation) {
      assert.equal(state.udpObservation.received, state.counts.total);
      assert.equal(state.udpObservation.repliesCompleted, state.counts.total);
      assert.equal(state.udpObservation.active, 0);
      assert.equal(state.udpObservation.errors, 0);
      assert.equal(state.udpObservation.durations.length, state.counts.total);
      assert.ok(
        state.udpObservation.durations.every((value) => Number.isFinite(value) && value >= 0),
      );
      if (stats.droppedDatagrams === null)
        assert.equal(stats.applicationDropObservation, 'not-applicable-no-application-drop-queue');
      else assert.equal(stats.droppedDatagrams, 0);
      assert.equal(stats.errors, 0);
    }
    return {
      sampledEchoes: state.counts.measured,
      warmupEchoes: state.counts.warmup,
      checkedEchoes: state.counts.total,
      independentClientProcessesWaited: state.counts.total,
      acceptedConnections: stats.acceptedConnections,
      receivedApplicationBytes: stats.receivedApplicationBytes,
      sentApplicationBytes: stats.sentApplicationBytes,
      measurements: [...state.results],
      maximumRetainedResults: state.counts.maximumRetained,
      listenerClosed: true,
      ...(state.identity
        ? {
            sampledTransport: 'unix',
            sampledPayloadBytes: state.input.size,
            unixSocketOwned: true,
            unixSocketInodeStable: true,
            unixSocketMode: 0o600,
            unixPathRemoved: true,
          }
        : {}),
      ...(state.udpObservation
        ? {
            sampledTransport: 'udp',
            sampledFamily: 'udp4',
            sampledPayloadBytes: 256,
            handlerReceivedDatagrams: state.udpObservation.received,
            handlerRepliesCompleted: state.udpObservation.repliesCompleted,
            handlerErrors: state.udpObservation.errors,
            activeHandlersAfterClose: state.udpObservation.active,
            observedApplicationDrops: stats.droppedDatagrams,
            applicationDropObservation:
              stats.applicationDropObservation ?? 'framework-local-application-drop-counter',
            observedSocketErrors: stats.errors,
            handlerDurationMs: {
              warmup: state.udpObservation.durations.slice(0, state.counts.warmup),
              measured: state.udpObservation.durations.slice(state.counts.warmup),
            },
            handlerTimingWindow: 'Handler entry through completion of the native reply callback',
            osNetworkLoss: null,
            deliveryGuaranteed: false,
          }
        : {}),
      ...(state.input.kind === 'tcp' && state.input.size === 65536
        ? { sampledTransport: 'tcp', sampledPayloadBytes: 65536 }
        : {}),
      ...(state.input.kind === 'tls'
        ? {
            sampledTransport: 'tls',
            sampledPayloadBytes: 64,
            completedAuthorizedTlsHandshakes: state.results.length,
            resumedTlsHandshakes: state.results.filter((value) => value.tls.sessionReused).length,
            observedTlsProtocols: [...new Set(state.results.map((value) => value.tls.protocol))],
            observedTlsCiphers: [...new Set(state.results.map((value) => value.tls.cipher))],
            tlsTimingOrigin: 'Before native TLS client construction, after reading its private CA',
            handshakeTimingWindow: 'Native TCP connect event through secureConnect',
          }
        : {}),
      opaqueKernelBufferBytes: null,
    };
  } finally {
    try {
      if (state) {
        state.closed = true;
        state.results.length = 0;
        await state.handle.stop();
      }
    } finally {
      sampledEchoes.delete(service);
    }
  }
}

export const socketCases = Object.freeze([
  ['tcp', 64],
  ['tcp', 65536],
  ['tls', 64],
  ['udp', 256],
  ['unix', 4096],
]);

export function socketClient(input) {
  return new Promise((resolve, reject) => {
    const child = fork(new URL('./socket-client.mjs', import.meta.url), [], {
      execPath: process.execPath,
      execArgv: ['--max-old-space-size=128'],
      env: { NODE_ENV: 'test' },
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    });
    let message,
      failed = false;
    const timer = setTimeout(() => {
      failed = true;
      child.kill('SIGKILL');
    }, 5000);
    child.once('message', (value) => {
      message = value;
    });
    child.once('error', () => {
      failed = true;
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      if (failed || code !== 0 || message?.ok !== true) {
        const error = new Error('The independent owned socket client failed');
        if (message?.code === 'ERR_TLS_CERT_ALTNAME_INVALID')
          error.code = 'ERR_TLS_CERT_ALTNAME_INVALID';
        reject(error);
      } else resolve(message.result);
    });
    child.send(input);
  });
}

/** Direct Node servers retain byte counters from actual I/O and await their owned handlers. */
export function nativeSocket() {
  const handles = [];
  function create(kind, options, udpHandler) {
    let server,
      binding,
      state = 'CREATED',
      received = 0,
      sent = 0,
      accepted = 0;
    const peers = new Set(),
      tasks = new Set(),
      failures = [];
    function own(work) {
      const task = work
        .catch((cause) => {
          failures.push(cause);
        })
        .finally(() => tasks.delete(task));
      tasks.add(task);
    }
    const handle = {
      async start() {
        if (kind === 'udp') {
          server = createSocket('udp4');
          server.on('message', (bytes, remote) =>
            own(
              (async () => {
                received += bytes.length;
                const reply = async (_datagram, payload) => {
                  await new Promise((done, reject) =>
                    server.send(payload, remote.port, remote.address, (cause) =>
                      cause ? reject(cause) : done(),
                    ),
                  );
                  sent += payload.length;
                };
                if (udpHandler) await udpHandler({ bytes }, { reply });
                else await reply(undefined, bytes);
              })(),
            ),
          );
        } else {
          const handler = (peer) => {
            peers.add(peer);
            own(
              (async () => {
                try {
                  for await (const bytes of peer) {
                    received += bytes.length;
                    await new Promise((done, reject) =>
                      peer.write(bytes, (cause) => (cause ? reject(cause) : done())),
                    );
                    sent += bytes.length;
                  }
                  peer.end();
                } finally {
                  peers.delete(peer);
                }
              })(),
            );
          };
          server =
            kind === 'tls'
              ? createTlsServer(
                  {
                    allowHalfOpen: true,
                    key: await readFile(options.tls.privateKeyFile),
                    cert: await readFile(options.tls.certificateFile),
                    minVersion: options.tls.minVersion ?? 'TLSv1.2',
                  },
                  handler,
                )
              : createServer({ allowHalfOpen: true }, handler);
          server.on('tlsClientError', (_cause, socket) => socket.destroy());
          server.on('connection', (socket) => {
            accepted++;
            peers.add(socket);
            socket.once('close', () => peers.delete(socket));
          });
        }
        server.on('error', (cause) => {
          failures.push(cause);
        });
        await new Promise((done, reject) => {
          server.once('error', reject);
          const target = kind === 'unix' ? { path: options.path } : { host: '127.0.0.1', port: 0 };
          if (kind === 'udp') server.bind({ address: '127.0.0.1', port: 0 }, done);
          else server.listen(target, done);
        });
        if (kind === 'unix' && options.mode !== undefined) await chmod(options.path, options.mode);
        state = 'LISTENING';
        const address = server.address();
        binding = kind === 'unix' ? { kind, path: address } : { kind, network: address };
        return binding;
      },
      async stop() {
        if (state === 'CLOSED') return;
        if (server) {
          for (const peer of peers) peer.destroy();
          await new Promise((done, reject) =>
            server.close((cause) => (cause ? reject(cause) : done())),
          );
          await Promise.all([...tasks]);
        }
        state = 'CLOSED';
        assert.equal(failures.length, 0);
      },
      stats: () => ({
        state,
        receivedApplicationBytes: received,
        sentApplicationBytes: sent,
        acceptedConnections: accepted,
        ...(kind === 'udp'
          ? {
              droppedDatagrams: null,
              applicationDropObservation: 'not-applicable-no-application-drop-queue',
              errors: failures.length,
            }
          : {}),
      }),
    };
    handles.push(handle);
    return handle;
  }
  return {
    createTcpServer: (options) => create('tcp', options),
    createTlsServer: (options) => create('tls', options),
    createUdpServer: (options, handler) => create('udp', options, handler),
    createUnixServer: (options) => create('unix', options),
    close: async () => {
      for (const handle of [...handles].reverse()) await handle.stop();
    },
  };
}

export async function verifySocket(service, fixture) {
  const results = [];
  let clientProcessesWaited = 0,
    acceptedConnections = 0,
    receivedApplicationBytes = 0,
    sentApplicationBytes = 0;
  for (const [kind, size] of socketCases) {
    const options = {
      name: kind + '-' + size,
      ...(kind === 'unix'
        ? { path: join(fixture.directory, 'echo.sock') }
        : { host: '127.0.0.1', port: 0 }),
      ...(kind === 'tls'
        ? {
            tls: {
              certificateFile: fixture.certificateFile,
              privateKeyFile: fixture.privateKeyFile,
              minVersion: 'TLSv1.2',
            },
          }
        : {}),
      ...(kind === 'udp' ? { family: 'udp4' } : {}),
    };
    const handler =
      kind === 'udp'
        ? async (datagram, server) => server.reply(datagram, datagram.bytes)
        : async (peer) => {
            for await (const bytes of peer.chunks()) await peer.send(bytes);
            await peer.end();
          };
    const method = {
      tcp: 'createTcpServer',
      tls: 'createTlsServer',
      udp: 'createUdpServer',
      unix: 'createUnixServer',
    }[kind];
    const handle = service[method](options, handler);
    try {
      const binding = await handle.start();
      const input = {
        kind,
        size,
        binding,
        marker: fixture.marker,
        caFile: fixture.certificateFile,
      };
      const observed = await socketClient(input);
      clientProcessesWaited++;
      if (kind === 'tls') {
        await assert.rejects(socketClient({ ...input, wrongName: true }), {
          code: 'ERR_TLS_CERT_ALTNAME_INVALID',
        });
        clientProcessesWaited++;
      }
      await handle.stop();
      const stats = handle.stats();
      assert.equal(stats.state, 'CLOSED');
      assert.equal(stats.receivedApplicationBytes, size);
      assert.equal(stats.sentApplicationBytes, size);
      if (kind !== 'udp') assert.equal(stats.acceptedConnections, kind === 'tls' ? 2 : 1);
      acceptedConnections += stats.acceptedConnections;
      receivedApplicationBytes += stats.receivedApplicationBytes;
      sentApplicationBytes += stats.sentApplicationBytes;
      if (kind === 'unix') await assert.rejects(lstat(options.path), { code: 'ENOENT' });
      results.push({
        kind,
        payloadBytes: size,
        ...observed,
        serverBytesVerified: true,
        closed: true,
      });
    } finally {
      await handle.stop();
    }
  }
  return {
    independentClientProcess: true,
    scenarios: results,
    tlsWrongNameRejected: true,
    unixPathRemoved: true,
    ...(fixture.sampleUnixEcho ||
    fixture.sampleTlsEcho ||
    fixture.sampleTcp64kEcho ||
    fixture.sampleUdpEcho
      ? {
          independentClientProcessesWaited: clientProcessesWaited,
          acceptedConnections,
          receivedApplicationBytes,
          sentApplicationBytes,
        }
      : {}),
  };
}
