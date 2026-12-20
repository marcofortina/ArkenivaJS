// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve, isAbsolute } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { startSamlFixture } from './saml-fixture.mjs';
import { samlPrivacyValues } from './saml-workload.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { samlAcsWindowOperations } from './saml-acs-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, samlAcsWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'SAML POST offers require one complete exchange');
assert.ok(checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])));
const output = plan?.output ?? args[1];
assert.ok(isAbsolute(output) && resolve(output) === output);
const sampleAcs = args[0] === '--smoke',
  timed = sampleAcs || checkedWindow,
  callbacks = checkedWindow
    ? plan.rate * (plan.warmupSeconds + plan.steadySeconds)
    : sampleAcs
      ? 120
      : 0;
assert.ok(
  !timed || process.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE === '1',
  'SAML ACS measurement requires an explicitly disposable environment',
);
const authority = await startSamlFixture();
try {
  const fixture = {
    ...authority.fixture,
    sampleAcs,
    ...(checkedWindow ? { checkedAcsWindow: true } : {}),
  };
  let protocol;
  await runPureComparison(
    {
      scenarioId: 'saml-native-signed-post-response-verification',
      fixture,
      worker: new URL('./saml-acs-worker.mjs', import.meta.url),
      privacyValues: samlPrivacyValues(fixture),
      privacyField: 'inputOccurrences',
      observeCoordinatorResources: timed,
      superviseProcessTree: true,
      sustainedOperations: samlAcsWindowOperations,
      ...(timed
        ? {
            resourceProfile: 'sustained',
            profileTimeoutMs: checkedWindow && !plan.measured ? 30000 : 300000,
          }
        : {}),
      async verifyCompletion(rows) {
        if (checkedWindow)
          for (const row of rows) {
            assert.equal(row.completion.verifiedSignedExchanges, callbacks);
            assert.equal(row.completion.checkedSignedExchanges, callbacks);
            assert.equal(
              row.completion.acsVerificationLatencyMs.sampleCount,
              plan.rate * plan.steadySeconds,
            );
            assert.equal(row.completion.retainedPrivateResponsesAfterCompletion, 0);
            assert.equal(row.completion.retainedCorrelationIdentifiers, 0);
          }
        protocol = authority.verify(4, callbacks + 3, { checkedWindow });
        await authority.close();
      },
      inputs: {
        nativeBackend: '@node-saml/node-saml@5.1.0',
        binding: 'HTTP-Redirect requests and HTTP-POST responses',
        preparedResponsesPerProfile: sampleAcs ? 120 : 0,
        measuredAcsVerificationsPerProfile: checkedWindow
          ? plan.rate * plan.steadySeconds
          : sampleAcs
            ? 100
            : 0,
        warmupAcsVerificationsPerProfile: checkedWindow
          ? plan.rate * plan.warmupSeconds
          : sampleAcs
            ? 20
            : 0,
        actualIdpRequestsPerProfile: callbacks + 3,
        maximumPrivatePreparedResponseBytes: checkedWindow ? 524288 : 8388608,
        ...(checkedWindow
          ? {
              maximumPendingPrivateResponses: 1,
              maximumPrivateResponseBytes: 524288,
              privateCorrelationCapacity: 4800,
            }
          : {}),
        samplingSupported: true,
      },
      observationCoverage: checkedWindow
        ? 'Every fixed offer creates a unique signed Redirect, obtains a correlated signed POST response from the verified HTTPS IdP and checks its consumed identity and untrusted tenant attribute. Retain complete-exchange batch timings and separate numeric consumeResponse latency samples with warmups excluded. The latter exclude request creation, IdP preparation and local identity assertions. Keep one private response and bounded private correlation identifiers; reject replay at completion and clear private state on all exits. Original metadata, replay, tampering and audience controls remain untimed. Parent independently verifies every IdP exchange and retires private PKI before final report creation. STANDARD/DETAILED sampling is .1/1.'
        : 'Each ACS callback consumes one unique pre-signed correlated response with the actual native SDK or public SAML plugin and checks the resulting identity and untrusted tenant attribute. Prepare requests and signed responses through the verified HTTPS IdP before timing. Retain 100 latency samples and exclude 20 warmups. Original metadata, replay, tampering and wrong-audience controls remain mandatory; reject replay again after the measured corpus. Parent independently verifies every IdP request/response and retires private PKI before final report creation.',
      limitations: checkedWindow
        ? 'Fixed offered load applies to complete exchanges; ACS arrival times depend on variable preparation. Separate consumeResponse timings include public worker isolation and native validation but exclude preparation, local identity assertions and final replay rejection. Ephemeral explicitly test-only correlation/replay stores; no durable cross-pod replay or browser-session claim. Native reference omits complete wrapper XML admission, durable persistence and cancellation policy. Whole-worker and separate parent IdP/collector resource scopes overlap and must not be summed; PKI preparation is outside them. No equivalent-policy overhead, failure-class timing, calibrated capacity, accreditation, five repetitions, hour soak or release acceptance claim.'
        : 'Fixed generic federation corpus and ephemeral explicitly test-only correlation/replay stores. ACS callback timings include public worker isolation, native validation and identity assertions; they exclude request creation, IdP network/signing preparation and the final replay check. Whole supervised worker lifecycle includes preparation and cleanup; separate coordinator resources include the parent HTTPS IdP and collector but exclude PKI preparation. Do not sum overlapping scopes. Native reference omits complete wrapper XML admission, durable persistence and cancellation policy. No browser transaction, durable multi-pod replay, matched open-loop load, failure-class timing, calibrated policy overhead, accreditation, repeated campaign, one-hour soak or release acceptance claim. STANDARD/DETAILED use diagnostic sampling1.',
    },
    args,
  );
  await writeFile(
    resolve(output, 'protocol-observation.json'),
    JSON.stringify(protocol, null, 2) + '\n',
    {
      mode: 0o600,
      flag: 'wx',
    },
  );
} catch (cause) {
  const observed = authority.observations();
  // An actual profile exchange proves the comparison allocated its exclusive output directory.
  if (observed.verifiedSignedRequests > 0)
    await writeFile(
      resolve(output, 'protocol-failure-observations.json'),
      JSON.stringify({ ...observed, validation: 'UNVERIFIED', releaseGate: false }, null, 2) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
  throw cause;
} finally {
  await authority.close();
}
