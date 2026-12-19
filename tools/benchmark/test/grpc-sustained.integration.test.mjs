// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';

for (const [component, operation] of [['grpc', 'mutual-tls-unary-bounce']]) {
  if (operation === 'mutual-tls-unary-bounce')
    test(`Malformed ${component} windows fail before output allocation`, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-foundation-window-invalid-')),
        output = join(directory, 'reports'),
        base = [
          '--sustained-smoke',
          '--operation',
          operation,
          '--rate',
          '5',
          '--batch',
          '1',
          '--output',
          output,
        ];
      try {
        for (const [index, value] of [
          [2, 'unknown'],
          [4, '05'],
          [6, '2'],
          [8, 'relative'],
        ]) {
          const args = [...base];
          args[index] = value;
          await assert.rejects(
            promisify(execFile)(
              process.execPath,
              [fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)), ...args],
              {
                timeout: 5000,
                maxBuffer: 65536,
                env: { ...process.env, ARKENIVA_GRPC_BENCHMARK_DISPOSABLE: '1' },
              },
            ),
          );
          await assert.rejects(stat(output), { code: 'ENOENT' });
        }
        await assert.rejects(
          promisify(execFile)(
            process.execPath,
            [fileURLToPath(new URL('../grpc.mjs', import.meta.url)), ...base],
            {
              timeout: 5000,
              maxBuffer: 65536,
              env: { ...process.env, ARKENIVA_GRPC_BENCHMARK_DISPOSABLE: '0' },
            },
          ),
        );
        await assert.rejects(stat(output), { code: 'ENOENT' });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });

  test(
    `Actual ${component} ${operation} windows validate every offered result`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_GRPC_BENCHMARK_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_GRPC_WINDOW_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'ak-foundation-window-'))
            : undefined,
        output = join(requested ?? temporary, operation);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)),
            '--sustained-smoke',
            '--operation',
            operation,
            '--rate',
            '5',
            '--batch',
            '1',
            '--output',
            output,
          ],
          { timeout: 80000, maxBuffer: 65536 },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.equal(report.records.length, 4);
        assert.doesNotMatch(
          encoded,
          /owned-grpc-private-value|arkenivajs-grpc-comparison-|127\.0\.0\.1/,
        );
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.resourceProfile, 'sustained');
        assert.equal(report.profileTimeoutMs, 30000);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          assert.deepEqual(profile.verification, {
            nativeClientIdentityVerified: true,
            actualUnaryVerified: true,
            exactInt64StringPreserved: true,
            binaryPayloadPreserved: true,
            actualOrderedStreamMessages: 3,
          });
          const result = profile.completion;
          for (const field of [
            'actualUnaryCallbacks',
            'successfulUnaryEchoes',
            'checkedUnaryResults',
          ])
            assert.equal(result[field], 15);
          assert.equal(result.totalUnaryCalls, 16);
          assert.equal(result.verificationUnaryCalls, 1);
          assert.equal(result.verificationStreams, 1);
          assert.equal(result.verificationStreamMessages, 3);
          assert.equal(result.serviceClosed, true);
          assert.equal(result.receiptCapacity, 16);
          for (const field of [
            'activeCallbacks',
            'retainedReceipts',
            'retainedPrivateResultsAfterCompletion',
          ])
            assert.equal(result[field], 0);
          assert.ok(result.requestMessageBytes > 0);
          assert.equal(result.requestMessageBytes, result.responseMessageBytes);
          assert.equal(result.messageByteScope, 'serialized-protobuf-only');
          assert.equal(result.http2TlsFramingBytes, null);
          assert.match(result.receiptDigest, /^[a-f0-9]{64}$/);
          const resource = profile.processTreeResource;
          assert.equal(resource.allChildrenWaited, true);
          assert.equal(resource.remainingOwnedProcesses, 0);
          assert.equal(resource.scope, 'whole-supervised-lifecycle');
          assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
          assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
          assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
          assert.ok(resource.observedProcessCount >= 2);
          assert.ok(resource.userCpuSeconds + resource.systemCpuSeconds > 0);
          const lifecycle = JSON.parse(
            await readFile(
              join(output, profile.mode.toLowerCase(), 'lifecycle-observations.json'),
              'utf8',
            ),
          );
          assert.equal(lifecycle.validation, 'UNVERIFIED');
          assert.equal(lifecycle.workerReportedOk, true);
          assert.equal(lifecycle.releaseGate, false);
          assert.deepEqual(lifecycle.resource, resource);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 10);
          assert.equal(record.warmupHelperCalls, 5);
          qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 1, seconds: 2 });
          for (const [phase, seconds] of [
            ['warmup', 1],
            ['steady', 2],
          ]) {
            const saved = JSON.parse(
              await readFile(
                join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
                'utf8',
              ),
            );
            assert.equal(saved.validation, 'UNVERIFIED');
            assert.equal(saved.releaseGate, false);
            qualifyPureBatchOffers(saved.load, { rate: 5, batchSize: 1, seconds });
          }
        }
        const protocol = JSON.parse(
          await readFile(join(output, 'protocol-observation.json'), 'utf8'),
        );
        assert.equal(protocol.actualUnaryCalls, 64);
        assert.equal(protocol.actualStreamCalls, 4);
        assert.equal(protocol.actualStreamedMessages, 12);
        assert.equal(protocol.distinctFixtureReceipts, 60);
        assert.equal(protocol.independentReceiptIntegrity, true);
        assert.ok(protocol.nativeChainAndCrlChecks >= 3);
        for (const field of ['requestMessageBytes', 'responseMessageBytes'])
          assert.equal(
            protocol[field],
            report.records.reduce((sum, row) => sum + row.completion[field], 0),
          );
        assert.equal(protocol.messageByteScope, 'serialized-protobuf-only');
        assert.equal(protocol.http2TlsFramingBytes, null);
        for (const field of ['activeHandlers', 'activeBridgeRequests', 'rejectedBridgeRequests'])
          assert.equal(protocol[field], 0);
        assert.equal(protocol.releaseGate, false);
        t.diagnostic(
          JSON.stringify({
            component,
            operation,
            profiles: 4,
            steadyCalls: 40,
            warmupCalls: 20,
            actualCallCallbacks: 60,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
}
