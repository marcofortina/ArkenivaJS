// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve, isAbsolute } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { startSamlFixture } from './saml-fixture.mjs';
import { samlPrivacyValues } from './saml-workload.mjs';
import { runPureComparison } from './pure-comparison.mjs';

const args = process.argv.slice(2);
assert.ok(args.length === 2 && ['--verify', '--smoke'].includes(args[0]));
assert.ok(isAbsolute(args[1]) && resolve(args[1]) === args[1]);
const sampleAcs = args[0] === '--smoke';
assert.ok(
  !sampleAcs || process.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE === '1',
  'SAML ACS smoke requires an explicitly disposable environment',
);
const authority = await startSamlFixture();
try {
  const fixture = { ...authority.fixture, sampleAcs };
  let protocol;
  await runPureComparison(
    {
      scenarioId: 'saml-native-signed-post-response-verification',
      fixture,
      worker: new URL('./saml-acs-worker.mjs', import.meta.url),
      privacyValues: samlPrivacyValues(fixture),
      privacyField: 'inputOccurrences',
      observeCoordinatorResources: sampleAcs,
      superviseProcessTree: true,
      ...(sampleAcs ? { resourceProfile: 'sustained', profileTimeoutMs: 300000 } : {}),
      async verifyCompletion() {
        protocol = authority.verify(4, sampleAcs ? 123 : 3);
        await authority.close();
      },
      inputs: {
        nativeBackend: '@node-saml/node-saml@5.1.0',
        binding: 'HTTP-Redirect requests and HTTP-POST responses',
        preparedResponsesPerProfile: sampleAcs ? 120 : 0,
        measuredAcsVerificationsPerProfile: sampleAcs ? 100 : 0,
        warmupAcsVerificationsPerProfile: sampleAcs ? 20 : 0,
        actualIdpRequestsPerProfile: sampleAcs ? 123 : 3,
        maximumPrivatePreparedResponseBytes: 8388608,
        samplingSupported: true,
      },
      observationCoverage:
        'Each ACS callback consumes one unique pre-signed correlated response with the actual native SDK or public SAML plugin and checks the resulting identity and untrusted tenant attribute. Prepare requests and signed responses through the verified HTTPS IdP before timing. Retain 100 latency samples and exclude 20 warmups. Original metadata, replay, tampering and wrong-audience controls remain mandatory; reject replay again after the measured corpus. Parent independently verifies every IdP request/response and retires private PKI before final report creation.',
      limitations:
        'Fixed generic federation corpus and ephemeral explicitly test-only correlation/replay stores. ACS callback timings include public worker isolation, native validation and identity assertions; they exclude request creation, IdP network/signing preparation and the final replay check. Whole supervised worker lifecycle includes preparation and cleanup; separate coordinator resources include the parent HTTPS IdP and collector but exclude PKI preparation. Do not sum overlapping scopes. Native reference omits complete wrapper XML admission, durable persistence and cancellation policy. No browser transaction, durable multi-pod replay, matched open-loop load, failure-class timing, calibrated policy overhead, accreditation, repeated campaign, one-hour soak or release acceptance claim. STANDARD/DETAILED use diagnostic sampling1.',
    },
    args,
  );
  await writeFile(
    resolve(args[1], 'protocol-observation.json'),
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
      resolve(args[1], 'protocol-failure-observations.json'),
      JSON.stringify({ ...observed, validation: 'UNVERIFIED', releaseGate: false }, null, 2) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
  throw cause;
} finally {
  await authority.close();
}
