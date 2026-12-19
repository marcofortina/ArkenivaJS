// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { runPureComparison } from './pure-comparison.mjs';
import { sftpWindowOperations } from './sftp-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import {
  sftpSettings,
  nativeSftp,
  sftpCorpus,
  sftpSamplePath,
  inspectSftpFile,
  sftpSampleBytes,
  sftpPressureBytes,
} from './sftp-workload.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, sftpWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'SFTP offers require one completed validated download');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory; full SFTP campaigns remain separate',
);
const measured = args[0] === '--smoke';
if (measured || checkedWindow)
  assert.equal(
    process.env.ARKENIVA_SFTP_BENCHMARK_DISPOSABLE,
    '1',
    'SFTP smoke measurements require an explicitly disposable runner',
  );
assert.ok(process.env.ARKENIVA_SFTP_FIXTURE, 'The owned private SFTP fixture metadata is required');
const metadata = JSON.parse(await readFile(process.env.ARKENIVA_SFTP_FIXTURE, 'utf8')),
  key = await readFile(metadata.privateKeyFile);
let fixture;
const prepared = new Set(),
  readbacks = [];
try {
  fixture = {
    ...Object.fromEntries(
      ['host', 'port', 'username', 'pins', 'root'].map((name) => [name, metadata[name]]),
    ),
    encodedKey: key.toString('base64'),
    fileStem: 'owned-comparison-' + randomBytes(16).toString('hex'),
    marker: 'owned-sftp-private-content',
    command: "owned-ssh-literal ' ; $(printf unexpected)",
  };
  const owner = sftpSettings(fixture);
  owner.close();
  if (measured || checkedWindow) {
    const preparation = await nativeSftp(fixture);
    try {
      const client = preparation.files.native('owned');
      for (const pressure of [false, true]) {
        const path = sftpSamplePath(fixture, pressure),
          data = sftpCorpus(fixture, pressure ? sftpPressureBytes : sftpSampleBytes);
        assert.equal(await client.exists(path), false);
        // Only exact absent random paths submitted with exclusive creation become cleanup candidates.
        prepared.add(path);
        await preparation.files.upload(
          'owned',
          {
            async *[Symbol.asyncIterator]() {
              for (let offset = 0; offset < data.length; offset += 8192)
                yield data.subarray(offset, offset + 8192);
            },
          },
          path,
        );
        readbacks.push({
          phase: 'before-profiles',
          ...(await inspectSftpFile(client, fixture, pressure)),
        });
      }
    } finally {
      await preparation.close();
    }
  }
  const inspectAndRetire = async () => {
    const inspection = await nativeSftp(fixture);
    try {
      const client = inspection.files.native('owned');
      if (measured || checkedWindow)
        for (const pressure of [false, true])
          readbacks.push({
            phase: 'after-profiles',
            ...(await inspectSftpFile(client, fixture, pressure)),
          });
      for (const suffix of ['.part', '.ready'])
        assert.equal(
          await inspection.files
            .native('owned')
            .exists(fixture.root + '/' + fixture.fileStem + suffix),
          false,
        );
      for (const path of prepared) {
        await client.delete(path, true);
        assert.equal(await client.exists(path), false);
      }
      prepared.clear();
    } finally {
      await inspection.close();
    }
    return {
      ownedFilesRemaining: 0,
      releaseGate: false,
      ...(measured || checkedWindow
        ? { independentReadbacks: readbacks, externalServerResourcesIncluded: false }
        : {}),
    };
  };
  let checkedProtocol;
  await runPureComparison(
    {
      scenarioId: 'sftp-ssh-native-server-verification',
      observeCoordinatorResources: measured || checkedWindow,
      superviseProcessTree: true,
      sustainedOperations: sftpWindowOperations,
      ...(checkedWindow
        ? {
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion() {
              checkedProtocol = await inspectAndRetire();
            },
          }
        : {}),
      fixture: checkedWindow ? { ...fixture, checkedWindow: true } : fixture,
      privacyValues: [
        fixture.encodedKey,
        fixture.username,
        fixture.root,
        fixture.fileStem,
        fixture.marker,
        fixture.command,
        ...fixture.pins,
        ...key
          .toString('utf8')
          .split(/\r?\n/)
          .filter((line) => line.length > 20),
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./sftp-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'ssh2-sftp-client@12.1.1 with shell-quote@1.12.0',
        operations: ['upload', 'list', 'rename', 'download', 'exec'],
        sourceChunkBytesMaximum: 8192,
        concurrency: 1,
        samplingSupported: true,
        measuredScenarios: ['download-validated-byte-stream'],
        measuredSamplesPerScenario: measured ? 100 : null,
        warmupCallbacksPerScenario: measured ? 20 : null,
        measuredFileBytes: measured || checkedWindow ? sftpSampleBytes : null,
        downloadHighWaterMarkBytes: 65536,
        expectedCorpusPreparedOutsideTiming: true,
        clientTcpNoDelay: measured || checkedWindow ? true : null,
        pressureFileBytes: measured || checkedWindow ? sftpPressureBytes : null,
        pressureConsumerHoldMs: measured || checkedWindow ? 50 : null,
        uploadTimingSupported: false,
        readAheadObservationScope: 'client-sdk-readable-only',
        traceSamplingRatio: {
          BASELINE: 0,
          FRAMEWORK: 0,
          STANDARD: checkedWindow ? 0.1 : 1,
          DETAILED: 1,
        },
      },
      observationCoverage: checkedWindow
        ? 'Every offered callback reuses the actual pinned-key 64 KiB SFTP download and checks every byte, SHA-256 receipt, total duration and first-byte observation. Numeric stream observations are bounded at 4800 callbacks. Callback validation reconciles before the existing untimed pressure and healthy probes. Independent before/after remote readbacks and removal of exact owned files must pass before the final report. STANDARD/DETAILED sampling is .1/1.'
        : 'Actual pinned-key OpenSSH uploads/downloads, remote size/readback, exact hashes, acknowledged rename and literal allowed command in four isolated profiles; real SDK export privacy. Explicit smoke retains actual Tinybench download samples, first delivered byte, total duration, actual byte/chunk counters and receipt integrity. Separate pressure probe holds only a real destination callback and passively observes a pre-EOF plateau in the pinned SDK Readable byte counter/queue. All profiles require supervised client lifecycle resources and physical stream retirement.',
      limitations: checkedWindow
        ? 'Synthetic files and an owned test account only. Native SDK streams omit framework path/metadata, admission, cancellation and lifecycle policy. All clients use the existing documented setNoDelay(true) tuning outside callbacks. Download latency includes destination equality/SHA checks. Pressure and healthy probes and independent remote readbacks are outside the retained callbacks. Observed SDK readableLength is not exact peak memory; opaque SSH/socket/server buffers remain null and remote producer pressure is not established. Worker/process-tree resources exclude the external server and parent/collector; separate coordinator observations retain their declared lifecycle scope. STANDARD/DETAILED sampling is .1/1. No upload timing, complete policy/resource equivalence, calibrated capacity/overhead, repeated campaign, soak or release claim.'
        : 'Synthetic files and owned test account only. Native baseline uses SDK streams and quoting but omits framework path/metadata, admission, cancellation and lifecycle policy. All measured clients explicitly use documented ssh2 Client.setNoDelay(true) before callbacks; these tuned diagnostic results are not default socket performance. Download latency includes bounded consumer equality/SHA checks; setup uploads and independent native readbacks are outside timing. STANDARD and DETAILED both force diagnostic sampling1. Passively sampled SDK readableLength is not exact peak memory: opaque SSH/socket/server buffers remain null and remote producer pressure is not established. Worker/process-tree resources exclude the external OpenSSH/container, parent observer and collector; separate coordinator observations retain their declared lifecycle scope. Standard rename acknowledgement is not atomic or durable publication. Upload timing, full policy equivalence, calibrated throughput/memory budgets, five repetitions and one-hour soak remain separate.',
    },
    args,
  );
  const protocol = checkedWindow ? checkedProtocol : await inspectAndRetire();
  await writeFile(
    resolve(plan?.output ?? args[1], 'protocol-observation.json'),
    JSON.stringify(protocol, null, 2) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  try {
    if (prepared.size > 0) {
      const cleanup = await nativeSftp(fixture);
      try {
        const client = cleanup.files.native('owned');
        for (const path of prepared) {
          await client.delete(path, true);
          assert.equal(await client.exists(path), false);
        }
      } finally {
        await cleanup.close();
      }
    }
  } finally {
    key.fill(0);
  }
}
