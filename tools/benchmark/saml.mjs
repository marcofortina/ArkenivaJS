// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { startSamlFixture } from './saml-fixture.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { samlPrivacyValues } from './saml-workload.mjs';
import { samlWindowOperations } from './saml-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, samlWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'SAML offers require one completed signed Redirect');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);
assert.ok(
  !(args[0] === '--smoke' || checkedWindow) ||
    process.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE === '1',
  'SAML smoke requires an explicitly disposable measurement environment',
);
const authority = await startSamlFixture();
try {
  const fixture = {
    ...authority.fixture,
    sampleRedirect: args[0] === '--smoke' || checkedWindow,
    ...(checkedWindow ? { checkedWindow: true } : {}),
    sampleReturnPath: '/owned-saml-correlation-' + randomBytes(16).toString('hex'),
  };
  let checkedObservation;
  await runPureComparison(
    {
      observeCoordinatorResources: args[0] === '--smoke' || checkedWindow,
      scenarioId: 'saml-native-signed-redirect-request-and-post-response-verification',
      sustainedOperations: samlWindowOperations,
      ...(checkedWindow
        ? {
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion() {
              checkedObservation = authority.verify(4);
              await authority.close();
            },
          }
        : args[0] === '--smoke'
          ? { profileTimeoutMs: 90000 }
          : {}),
      fixture,
      privacyValues: samlPrivacyValues(fixture),
      privacyField: 'inputOccurrences',
      worker: new URL('./saml-worker.mjs', import.meta.url),
      superviseProcessTree: true,
      inputs: {
        nativeBackend: '@node-saml/node-saml@5.1.0',
        requestsPerProfile: checkedWindow
          ? 3 + plan.rate * (plan.warmupSeconds + plan.steadySeconds)
          : args[0] === '--smoke'
            ? 123
            : 3,
        actualIdpRequestsPerProfile: 3,
        binding: 'HTTP-Redirect requests and HTTP-POST responses',
        samplingSupported: true,
        sampledRedirectCreationsPerProfile: checkedWindow
          ? plan.rate * plan.steadySeconds
          : args[0] === '--smoke'
            ? 100
            : 0,
        warmupRedirectCreationsPerProfile: checkedWindow
          ? plan.rate * plan.warmupSeconds
          : args[0] === '--smoke'
            ? 20
            : 0,
      },
      observationCoverage: checkedWindow
        ? 'Every offered signed Redirect creation awaits the existing SDK and independently verifies exact RSA-SHA256 query bytes, bounded XML, destination, ACS, issuer and unique correlation before completion. Only bounded SHA256 correlation digests are retained privately and cleared on completion or failure. Original signed metadata, IdP exchanges, identity, replay, tampering and audience controls remain untimed. Parent verifies original IdP counts and retires private PKI before final report creation. STANDARD/DETAILED sampling is .1/1.'
        : 'Actual signed SP requests reach a separately owned verified HTTPS IdP bridge, which checks every SP signature and request/ACS/issuer correlation before signing a response. Four profiles retain signed metadata, actual signed identity, replay, tampering and audience rejection without trusting tenant attributes. Parent independently counts twelve signature-verified requests/responses. Optional smoke creates signed Redirect transfers and independently verifies exact RSA-SHA256 query bytes, bounded XML, pinned destination/ACS/issuer and unique correlation for every callback. Actual SDK exports omit assertions, identities, private return-path correlation and keys.',
      limitations:
        'Fixed generic federation profile and ephemeral unit-only replay/correlation stores; no durable multi-pod replay claim. Measured creation includes independent signature/XML checks but sends no measured IdP request and is not an ACS verification or browser transaction. Native reference omits complete XML admission, durable persistence, worker cancellation isolation, logout and framework identity provenance; no equivalent-policy overhead claim. Whole-lifecycle supervision includes Node worker-thread CPU/RSS through their owning process; parent collector, PKI generation and HTTPS IdP resources are excluded from that worker scope. Separate coordinator observations include in-process collector and HTTPS IdP work per profile, excluding PKI preparation and native children. Sampled summed RSS is not exact peak/PSS and can repeat shared pages or miss short peaks. Legacy STANDARD sampling is diagnostic1; checked STANDARD uses .1 and DETAILED1, no production sampling budget, accreditation, dedicated-runner gate, five repetitions, one-hour soak or release acceptance.',
    },
    args,
  );
  await writeFile(
    resolve(plan?.output ?? args[1], 'protocol-observation.json'),
    JSON.stringify(checkedWindow ? checkedObservation : authority.verify(4), null, 2) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  await authority.close();
}
