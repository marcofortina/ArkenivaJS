// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { startGrpcFixture } from './grpc-fixture.mjs';
import { requireGrpcProcessTreeResource } from './grpc-workload.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { grpcWindowOperations } from './grpc-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, grpcWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'gRPC offers require one completed unary echo');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory; full gRPC campaigns remain separate',
);
const measured = args[0] === '--smoke';
if (measured || checkedWindow)
  assert.equal(
    process.env.ARKENIVA_GRPC_BENCHMARK_DISPOSABLE,
    '1',
    'gRPC smoke measurements require an explicitly disposable runner',
  );
const authority = await startGrpcFixture(
  checkedWindow
    ? {
        checkedWindow: true,
        receiptsPerProfile: 1 + plan.rate * (plan.warmupSeconds + plan.steadySeconds),
      }
    : undefined,
);
const verifyProtocol = async (records) => {
  for (const row of records)
    if (measured || checkedWindow) requireGrpcProcessTreeResource(row.processTreeResource);
  const protocol = authority.verify(
    records.length,
    records.map((row) => row.completion),
    measured || checkedWindow,
  );
  await authority.close();
  return protocol;
};
try {
  let checkedProtocol;
  const report = await runPureComparison(
    {
      observeCoordinatorResources: measured || checkedWindow,
      scenarioId: 'grpc-native-mutual-tls-unary-and-stream-verification',
      superviseProcessTree: true,
      sustainedOperations: grpcWindowOperations,
      ...(checkedWindow
        ? {
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion(records) {
              checkedProtocol = await verifyProtocol(records);
            },
          }
        : {}),
      fixture: authority.fixture,
      privacyValues: authority.privacyValues,
      privacyField: 'inputOccurrences',
      worker: new URL('./grpc-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: '@grpc/grpc-js@1.14.6 and @grpc/proto-loader@0.8.1',
        verificationCallsPerProfile: 2,
        scenarios: ['mutual-tls-unary-bounce'],
        measuredSamplesPerScenario: measured ? 100 : null,
        warmupCallbacksPerScenario: measured ? 20 : null,
        traceSamplingRatio: {
          BASELINE: 0,
          FRAMEWORK: 0,
          STANDARD: checkedWindow ? 0.1 : 1,
          DETAILED: 1,
        },
        streamedMessagesPerProfile: 3,
        concurrency: 1,
        samplingSupported: true,
      },
      observationCoverage: checkedWindow
        ? 'Every offer reuses the actual mutual-TLS unary protobuf echo and checks exact int64 strings, binary bytes and a fresh private fixture correlation. Bounded client/server receipt corpora and ordered aggregate digests reconcile before the final report; actual server handlers, native chain/CRL bridge and channels must retire. Original ordered three-message stream verification remains outside retained unary samples. STANDARD/DETAILED sampling is .1/1.'
        : 'Four actual mutual-TLS gRPC profiles verify native client identity, unary int64/string and binary fidelity, ordered server streaming and independent parent call counts. Framework peers additionally complete the existing native OpenSSL path/CRL provider through an authenticated private test bridge. Actual SDK exports exclude payloads, endpoints, key material and provider data. Explicit smoke retains actual Tinybench unary latency samples and exact callback counts; the independent server validates full decoded protobuf inputs/outputs and aggregate fixture receipt integrity. Existing ordered stream verification remains outside samples. Every measured profile requires supervised whole-process lifecycle resources and physical cleanup. STANDARD and DETAILED both use diagnostic trace sampling1.',
      limitations:
        'Small valid protobuf corpus and test-only external credential/trust providers. Native grpc-js baseline verifies certificate trust/hostname but omits framework asynchronous CRL/identity policy, immutable descriptor capture, admission, cancellation and lifecycle checks. No authenticated application/tenant authority is granted or claimed. No bidi, distributed identity, complete client/server cost accounting, policy-equivalent overhead, calibrated budget, five repetitions or one-hour soak acceptance.',
    },
    args,
  );
  const protocol = checkedWindow ? checkedProtocol : await verifyProtocol(report.records);
  const encodedProtocol = JSON.stringify(protocol, null, 2) + '\n';
  for (const value of authority.privacyValues)
    assert.equal(
      encodedProtocol.includes(value),
      false,
      'Private gRPC input reached protocol evidence',
    );
  await writeFile(resolve(plan?.output ?? args[1], 'protocol-observation.json'), encodedProtocol, {
    mode: 0o600,
    flag: 'wx',
  });
} finally {
  try {
    await authority.close();
  } finally {
    authority.privacyValues.length = 0;
  }
}
