// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile, rename, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createItalianEidFixture } from './italian-eid-fixture.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { italianEidSustainedPlan } from './italian-eid-policy.mjs';
import { runItalianEidSustained, assertItalianEidEvidence } from './italian-eid-sustained.mjs';

export function italianEidArguments(args) {
  if (args[0] === '--measure') return { operation: '--measure', ...italianEidSustainedPlan(args) };
  assert.ok(
    args.length === 3 &&
      ['--verify', '--smoke'].includes(args[0]) &&
      ['spid-oidc', 'cie-oidc'].includes(args[1]),
    'Use --verify or --smoke, spid-oidc or cie-oidc, and a fresh absolute external report directory',
  );
  assert.equal(
    resolve(args[2]),
    args[2],
    'The eID report directory must be absolute and normalized',
  );
  return { operation: args[0], system: args[1].split('-')[0], directory: args[2] };
}
export async function runItalianEid(args = process.argv.slice(2)) {
  const selected = italianEidArguments(args);
  if (selected.operation === '--measure') return runItalianEidSustained(args);
  assert.ok(
    selected.operation !== '--smoke' || process.env.ARKENIVA_EID_BENCHMARK_DISPOSABLE === '1',
    'Italian eID smoke requires an explicitly disposable environment',
  );
  const startedAt = new Date().toISOString();
  const authority = await createItalianEidFixture(selected.system);
  try {
    const report = await runPureComparison(
      {
        observeCoordinatorResources: selected.operation === '--smoke',
        scenarioId: selected.system + '-oidc-native-protocol-and-public-federation-comparison',
        fixture: authority.fixture,
        trustAnchorFile: authority.fixture.caFile,
        privacyValues: authority.privacyValues,
        privacyField: 'inputOccurrences',
        worker: new URL('./italian-eid-worker.mjs', import.meta.url),
        inputs: {
          nativeBackend: 'openid-client@6.8.8 and jose@6.2.13',
          system: selected.system,
          protocol: 'OIDC authorization code, signed request object and PKCE S256',
          intendedSamples: selected.operation === '--smoke' ? 100 : 0,
          intendedWarmup: selected.operation === '--smoke' ? 20 : 0,
          concurrency: 1,
          productionStandardProfile: false,
          policyEquivalentBaseline: false,
        },
        observationCoverage:
          'Actual verified HTTPS issuer checks every signed authorization request, unique one-use code, private-key client assertion and PKCE. Public framework callbacks require current signed federation participation and genuine canonical AuthService tenant provenance. Independent token and UserInfo counters reconcile each cycle. SDK exports use only bounded operation and outcome categories.',
        limitations:
          'Controlled synthetic OIDC protocol reference, not a policy-equivalent Italian federation implementation or complete browser/card transaction. Native reference omits full membership, protected durable state, canonical mapping, admission and lifecycle policy. The bounded test-memory state is not a shared production backend. This diagnostic subset uses standard/detailed trace sampling1. Worker-only resources exclude the parent HTTPS/provider/PKI processes. Separate coordinator observations include aggregate parent issuer/provider/collector work and observer overhead, excluding child processes, fixture PKI setup/retirement and final reporting; individual provider costs remain unknown. Sustained matched-load acceptance, SPID SAML, dedicated-runner calibration, five repeats, one-hour soak, interoperability and accreditation remain separate gates.',
      },
      [selected.operation, selected.directory],
    );
    const observed = authority.observations();
    for (const row of report.records)
      if (row.quality)
        for (const name of ['spansStarted', 'spansEnded', 'activeSpans'])
          assert.equal(
            row.quality[name],
            0,
            'The direct metrics-only identity adapter unexpectedly created a span',
          );
    const cycles = report.records.reduce(
      (total, row) => total + 1 + row.completion.actualTokenResponses,
      0,
    );
    assert.equal(observed.signedRequests, cycles);
    assert.equal(observed.tokenRequests, cycles);
    assert.equal(observed.acceptedTokens, cycles);
    assert.equal(observed.userInfoRequests, cycles);
    assert.equal(observed.canonicalTokens, (cycles * 3) / 4);
    assert.equal(observed.pendingCodes, 0);
    assert.equal(observed.activeRequests, 0);
    assert.equal(observed.providerFailures, 0);
    await writeFile(
      resolve(selected.directory, 'protocol-observation.json'),
      JSON.stringify(
        {
          ...observed,
          fixtureProvider: 'bounded-test-memory',
          parentIssuerResources: null,
          parentProviderResources: null,
          parentPkiResources: null,
          policyEquivalentBaseline: false,
          releaseGate: false,
        },
        null,
        2,
      ) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
    const sourceFilesSha256 = {};
    for (const name of [
      'italian-eid.mjs',
      'italian-eid-worker.mjs',
      'italian-eid-workload.mjs',
      'italian-eid-fixture.mjs',
      'pure-worker.mjs',
      'pure-comparison.mjs',
      'http-tls.mjs',
      ...(selected.operation === '--smoke' ? ['coordinator-resources.mjs', 'gc-observer.mjs'] : []),
    ])
      sourceFilesSha256[name] = createHash('sha256')
        .update(await readFile(new URL(name, import.meta.url)))
        .digest('hex');
    const final = {
      ...report,
      startedAt,
      sourceFilesSha256,
      mode: 'all-four-profiles',
      loadProfile: {
        kind: selected.operation.slice(2),
        concurrency: 1,
        warmupIterations: selected.operation === '--smoke' ? 20 : 0,
        iterations: selected.operation === '--smoke' ? 100 : 0,
        durationSeconds: null,
      },
      sampleCount: report.records.reduce(
        (sum, row) => sum + row.records.reduce((count, record) => count + record.sampleCount, 0),
        0,
      ),
      iterations: selected.operation === '--smoke' ? 100 : 0,
      percentilesAndThroughput: report.records.map((row) => ({
        mode: row.mode,
        operations: row.records.map((record) => ({
          operation: record.operation,
          latencyNanoseconds: record.latencyNanoseconds,
          throughputOpsPerSecond: record.throughputOpsPerSecond,
        })),
      })),
      errors: 0,
      cpuAndRss: report.records.map((row) => ({ mode: row.mode, resource: row.resource })),
      queueQuality: report.records.map((row) => ({ mode: row.mode, quality: row.quality })),
      environmentVersions: {
        node: process.version,
        openssl: process.versions.openssl,
        openidClient: '6.8.8',
        jose: '6.2.13',
        fixture: 'owned synthetic HTTPS issuer, bounded test-memory state',
        database: 'not applicable',
        imageDigest: null,
        imageCoverage:
          'Unsupervised diagnostic records no container identity or quota claim; use the sustained runner manifest for those observations',
      },
      coverage: {
        protocol: true,
        publicFederationAndCanonicalIdentity: true,
        durableSharedState: false,
        physicalCardOrLiveAccount: false,
        policyEquivalentBaseline: false,
        normativeSustainedDuration: false,
      },
      adapterTracing: {
        instrumented: false,
        observedStartedSpans: 0,
        observedEndedSpans: 0,
        traceBodiesObserved: null,
        tracePayloadCoverage:
          'The generic diagnostic collector reports total bodies without classifying signals; paced/sustained identity collectors independently require zero trace bodies',
      },
    };
    assertItalianEidEvidence(final, authority.privacyValues);
    await rename(
      resolve(selected.directory, 'report.json'),
      resolve(selected.directory, 'diagnostic-report.json'),
    );
    await writeFile(
      resolve(selected.directory, 'report.json'),
      JSON.stringify(final, null, 2) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
    return final;
  } catch (error) {
    await writeFile(
      resolve(selected.directory, 'failure.json'),
      JSON.stringify({
        validation: 'REJECTED',
        releaseGate: false,
        diagnostics: authority.diagnostics(),
        counters: authority.observations(),
      }) + '\n',
      { mode: 0o600, flag: 'wx' },
    );
    throw error;
  } finally {
    await authority.close();
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  runItalianEid().catch(() => {
    console.error('The Italian eID comparison failed; inspect retained private observations');
    process.exitCode = 1;
  });
