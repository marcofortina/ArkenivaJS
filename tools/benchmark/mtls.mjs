// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { startMtlsFixture } from './mtls-fixture.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { mtlsWindowOperations } from './mtls-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { mtlsIterations, mtlsWarmupIterations } from './mtls-workload.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, mtlsWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'mTLS offers require one physically completed exchange');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);
if (args[0] === '--smoke' || checkedWindow)
  assert.equal(
    process.env.ARKENIVA_MTLS_BENCHMARK_DISPOSABLE,
    '1',
    'mTLS smoke requires an explicitly disposable measurement environment',
  );
const authority = await startMtlsFixture(
  args[0] === '--smoke' || checkedWindow,
  checkedWindow
    ? {
        checkedWindow: true,
        exchangesPerProfile: 1 + plan.rate * (plan.warmupSeconds + plan.steadySeconds),
      }
    : undefined,
);
const countExchanges = (records) =>
  records.reduce((sum, row) => {
    assert.equal(
      row.completion.checkedExchanges,
      row.completion.sampledHandshakes + row.completion.warmupHandshakes,
    );
    return sum + row.completion.checkedExchanges;
  }, 0);
try {
  let checkedProtocol;
  const report = await runPureComparison(
    {
      observeCoordinatorResources: args[0] === '--smoke' || checkedWindow,
      scenarioId: 'mtls-native-two-stage-http2-service-identity-verification',
      sustainedOperations: mtlsWindowOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion(records) {
              await authority.quiescent();
              checkedProtocol = authority.verify(4 + countExchanges(records));
              await authority.close();
            },
          }
        : {}),
      fixture: authority.fixture,
      privacyValues: [
        ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
        ...authority.privacyValues,
        'localhost',
        '127.0.0.1',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./mtls-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'node:tls, node:http2, node:crypto and independent OpenSSL PKI authority',
        requestsPerProfile: 1,
        samplingSupported: true,
        measuredOperation:
          'Fresh TLS1.3 mutual handshake, asynchronous peer policy, one HTTP2 response and physical close',
        samplesPerProfile: checkedWindow
          ? plan.rate * plan.steadySeconds
          : args[0] === '--smoke'
            ? mtlsIterations
            : 0,
        warmupPerProfile: checkedWindow
          ? plan.rate * plan.warmupSeconds
          : args[0] === '--smoke'
            ? mtlsWarmupIterations
            : 0,
        concurrency: 1,
        tlsSessionReuse: false,
      },
      observationCoverage: checkedWindow
        ? 'Every fixed offer awaits a real fresh non-resumed TLS1.3 mutual handshake, actual HTTP2 negotiation, exact authorized response and physical session closure. Both roles perform independent socket-derived OpenSSL chain/purpose/CRL checks before application data. Each result and outer validation are checked without retaining result arrays. Parent session/request/provider counters reconcile and owned PKI/listeners retire before final report creation. STANDARD/DETAILED sampling is .1/1; parent server/provider/OpenSSL resources remain excluded from worker/process-tree observations; aggregate parent JavaScript is separately observed for the coordinator, while native OpenSSL descendants remain excluded.'
        : 'Four actual TLS1.3 mutual-authentication profiles negotiate HTTP2. Both server and client independently verify actual socket-derived peer DER with chain, purpose and CRL checks before authorized application data. Optional100-sample20-warmup smoke opens a new non-resumed connection for every callback, awaits one exact response and physical session closure. Parent independently counts484 fresh sessions, requests and successful peer checks for each role, one stream per session and zero remaining sessions/provider work. Actual SDK exports exclude identities, credentials, certificate fingerprints and endpoint.',
      limitations:
        'Owned test-only private PKI, single explicit profile and fixed valid request. Timed work includes material preparation, native mutual handshake, asynchronous application peer policy, HTTP2 response and physical close; it does not isolate TLS handshake latency. Native baseline omits full framework material validation, generation provenance, atomic reload, runtime admission and cancellation policy. Worker resources exclude parent HTTP2 server, PKI provider and its native OpenSSL descendants. Timed coordinator observations separately include aggregate parent HTTP2, provider and collector JavaScript, but exclude native OpenSSL descendants; isolated provider/server and native-child CPU/RSS remain unknown. No mesh/proxy identity claim, production provider, complete process-tree resource parity, calibrated budget, five repeats or one-hour soak acceptance.',
    },
    args,
  );
  await authority.quiescent();
  const encoded =
    JSON.stringify(
      checkedWindow ? checkedProtocol : authority.verify(4 + countExchanges(report.records)),
      null,
      2,
    ) + '\n';
  for (const value of [
    ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
    ...authority.privacyValues,
  ])
    assert.equal(encoded.includes(value), false);
  await writeFile(resolve(plan?.output ?? args[1], 'protocol-observation.json'), encoded, {
    mode: 0o600,
    flag: 'wx',
  });
} finally {
  await authority.close();
}
