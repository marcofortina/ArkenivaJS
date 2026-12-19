// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, chmod, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { runPureComparison } from './pure-comparison.mjs';

const args = process.argv.slice(2),
  sustained = /^--(pilot|window-smoke)-(tcp64|tcp64k|tls|udp|unix)$/.exec(args[0] ?? '');
assert.ok(
  args.length === 2 &&
    (sustained ||
      [
        '--verify',
        '--smoke',
        '--smoke-unix',
        '--smoke-tls',
        '--smoke-tcp64k',
        '--smoke-udp',
      ].includes(args[0])),
  'Use an existing socket smoke or --pilot-TRANSPORT / --window-smoke-TRANSPORT with a fresh absolute external report directory',
);
const measure = args[0] !== '--verify',
  unix = args[0] === '--smoke-unix' || sustained?.[2] === 'unix',
  tls = args[0] === '--smoke-tls' || sustained?.[2] === 'tls',
  tcp64k = args[0] === '--smoke-tcp64k' || sustained?.[2] === 'tcp64k',
  udp = args[0] === '--smoke-udp' || sustained?.[2] === 'udp';
assert.ok(
  !measure || process.env.ARKENIVA_SOCKET_BENCHMARK_DISPOSABLE === '1',
  'Socket smoke requires an explicitly disposable measurement environment',
);
if (sustained)
  assert.equal(
    process.env.ARKENIVA_SOCKET_SUSTAINED_DISPOSABLE,
    '1',
    'Sustained socket windows require explicit disposable authority',
  );
assert.ok(!unix || process.platform === 'linux', 'Unix socket sampling requires Linux');
const directory = await mkdtemp('/tmp/arkenivajs-socket-comparison-');
const fixture = {
  directory,
  certificateFile: join(directory, 'server.pem'),
  privateKeyFile: join(directory, 'server.key'),
  marker: randomBytes(24).toString('hex'),
  sampleEcho: measure,
  ...(sustained
    ? { sustainedEcho: { kind: sustained[1] === 'pilot' ? 'pilot' : 'smoke', rate: 2 } }
    : {}),
  sampleUnixEcho: unix,
  ...(tls ? { sampleTlsEcho: true } : {}),
  ...(tcp64k ? { sampleTcp64kEcho: true } : {}),
  ...(udp ? { sampleUdpEcho: true } : {}),
};
try {
  await chmod(directory, 0o700);
  await promisify(execFile)(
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
      '/CN=Owned Socket Comparison',
      '-addext',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout',
      fixture.privateKeyFile,
      '-out',
      fixture.certificateFile,
    ],
    { timeout: 10000, maxBuffer: 65536 },
  );
  await chmod(fixture.privateKeyFile, 0o600);
  await runPureComparison(
    {
      observeCoordinatorResources: measure,
      scenarioId: sustained
        ? `socket-window-${sustained[2]}-independent-client-lifecycle`
        : unix
          ? 'socket-unix-independent-client-lifecycle'
          : tls
            ? 'socket-tls-independent-client-lifecycle'
            : tcp64k
              ? 'socket-tcp64k-independent-client-lifecycle'
              : udp
                ? 'socket-udp-independent-client-lifecycle'
                : 'socket-native-independent-client-verification',
      fixture,
      privacyValues: [
        ...Object.values(fixture).filter((value) => typeof value === 'string'),
        '127.0.0.1',
        'localhost',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./socket-worker.mjs', import.meta.url),
      superviseProcessTree: true,
      ...(sustained ? { resourceProfile: 'sustained', profileTimeoutMs: 280000 } : {}),
      inputs: {
        nativeBackend: 'Node net, tls and dgram',
        scenarios: ['tcp64', 'tcp65536', 'tls64', 'udp256', 'unix4096'],
        independentClientProcess: true,
        concurrency: 1,
        testCertificateKey: 'EC P-256',
        samplingSupported: true,
        measuredScenario: unix
          ? 'Unix4096 independent client process lifecycle and echo'
          : tls
            ? 'TLS64 independent client process lifecycle, handshake and echo'
            : tcp64k
              ? 'TCP65536 independent client process lifecycle and echo'
              : udp
                ? 'UDP256 independent client process lifecycle and echo'
                : 'TCP64 independent client process lifecycle and echo',
        ...(unix ? { sampledTransport: 'unix', sampledPayloadBytes: 4096 } : {}),
        ...(tcp64k ? { sampledTransport: 'tcp', sampledPayloadBytes: 65536 } : {}),
        ...(udp
          ? { sampledTransport: 'udp', sampledFamily: 'udp4', sampledPayloadBytes: 256 }
          : {}),
        ...(tls
          ? {
              sampledTransport: 'tls',
              sampledPayloadBytes: 64,
              minimumTlsVersion: 'TLSv1.3',
              sessionReuseAllowed: false,
              hostnameVerificationRequired: true,
            }
          : {}),
        samplesPerProfile: sustained ? (sustained[1] === 'pilot' ? 360 : 4) : measure ? 100 : 0,
        warmupEchoesPerProfile: sustained ? (sustained[1] === 'pilot' ? 120 : 2) : measure ? 20 : 0,
        ...(sustained
          ? {
              fixedOfferedRate: 2,
              warmupSeconds: sustained[1] === 'pilot' ? 60 : 1,
              measuredSeconds: sustained[1] === 'pilot' ? 180 : 2,
              onePairedTrial: true,
              calibrationStatus: 'NOT_CALIBRATED',
            }
          : {}),
      },
      observationCoverage:
        'Actual independent-process native clients verify byte identity over five transport scenarios in four isolated server profiles; real listener counters, TLS hostname rejection, closed handles and Unix path retirement are checked. Optional ' +
        (unix ? 'Unix4096' : tls ? 'TLS64' : tcp64k ? 'TCP65536' : udp ? 'UDP256' : 'TCP64') +
        (sustained
          ? ' fixed-offer windows await every independent client lifecycle and retain all offer outcomes before physical closure. '
          : ' smoke awaits120 distinct client process lifecycles, verifies every exact echo and reconciles independent listener byte/connection counters before physical closure. ') +
        (unix
          ? 'The sampled Unix socket has owned mode0600 and a stable device/inode before close; its path must be absent afterward. '
          : '') +
        (tls
          ? 'Every sampled TLS client reports an authorized nonresumed TLS1.3 handshake, actual cipher and certificate key metadata; separate monotonic TCP-connect, handshake and payload timing windows are retained. '
          : '') +
        (udp
          ? 'UDP counters distinguish admitted handlers, completed reply callbacks, actual application bytes and local application drops/errors. Bounded monotonic handler durations include the native reply callback; client acceptance requires the owned peer tuple. '
          : '') +
        'Supervision includes server worker and actual descendant clients. SDK exports exclude payloads and endpoints.',
      limitations:
        'The bounded ' +
        (unix ? 'Unix4096' : tls ? 'TLS64' : tcp64k ? 'TCP65536' : udp ? 'UDP256' : 'TCP64') +
        (sustained
          ? ' scenario includes child process startup, IPC, connection, echo and physical client exit in each fixed-offer callback. '
          : ' scenario includes child process startup, IPC, connection, echo and physical client exit in each Tinybench callback. ') +
        'This is not steady-connection echo latency. Client first-byte and exchange observations start after native socket construction and exclude process startup/IPC. ' +
        (tls
          ? 'Additional TLS connect-origin timings begin before client construction after CA reading; handshake timing spans TCP connect through secureConnect, while payload timings begin at secureConnect. Certificate metadata inspection is outside those TLS event windows but remains inside full child lifecycle latency. '
          : '') +
        'Other transport scenarios remain verification only. Raw stream chunks are never treated as framed messages. Native Node baseline omits framework admission, bounded queues, cancellation and lifecycle checks. UDP proves only observed local request/reply, with no reliability or OS-loss claim. Separate coordinator observations include parent collector/orchestration and observer overhead, excluding child processes, certificate setup/removal and final reporting. Keep resource scopes separate. Sampled summed RSS is not exact peak/PSS; opaque kernel buffers remain unknown. No handshake-rate, backpressure campaign, calibrated policy-equivalent overhead, dedicated-runner budgets, five repetitions, one-hour soak or release acceptance.',
    },
    sustained || unix || tls || tcp64k || udp ? ['--smoke', args[1]] : args,
  );
} finally {
  await rm(directory, { recursive: true, force: true });
}
