// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { startDnsFixture } from '../../examples/dns/dist/fixture.js';
import { runPureComparison } from './pure-comparison.mjs';
import { dnsTypes, dnsOperations, verifyDnsTelemetry } from './dns-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2);
const sustained = ['--sustained-smoke', '--sustained-measure'].includes(args[0])
  ? pureSustainedPlan(args, dnsOperations)
  : undefined;
if (sustained) assert.equal(sustained.batchSize, 1, 'DNS offers require exactly one call');
else
  assert.ok(
    args.length === 2 && ['--verify', '--smoke'].includes(args[0]),
    'Use --verify or --smoke with a fresh absolute external report directory',
  );
const output = sustained?.output ?? args[1];
const before = dns.getServers(),
  authority = await startDnsFixture();
try {
  const fixture = { server: authority.server, hostname: 'internal.test' };
  const report = await runPureComparison(
    {
      scenarioId: 'dns-protocol-comparison',
      observeCoordinatorResources: true,
      sustainedOperations: dnsOperations,
      fixture,
      privacyValues: [
        fixture.server,
        fixture.hostname,
        '192.0.2.',
        '198.51.100.',
        '127.0.0.1',
        'localhost',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./dns-worker.mjs', import.meta.url),
      inputs: {
        operations: dnsOperations,
        nativeBackend: 'node:dns/promises c-ares and getaddrinfo',
        deterministicFreshNames: true,
        samplesPerOperation: 100,
        warmupIterations: 20,
        concurrency: 1,
      },
      observationCoverage:
        'The actual DNS plugin records bounded operation diagnostics in standard/detailed profiles; native protocol queries use one owned nonforwarding loopback authority. No global resolver changes.',
      limitations:
        'Local controlled DNS protocol smoke; fresh deterministic query names reduce cache effects. Not external DNS latency, DNSSEC, SSRF authorization, startup/shutdown overhead, release budget, five repetitions or soak evidence.',
      async verifyCompletion(profiles) {
        // Each profile verifies every record family and one reverse lookup.
        const preflight = 4 * (dnsTypes.length + 1);
        let expected = null;
        if (sustained && sustained.operation !== 'reverse') {
          expected = preflight;
          if (dnsTypes.some((type) => 'resolve' + type === sustained.operation))
            expected += 4 * sustained.rate * (sustained.warmupSeconds + sustained.steadySeconds);
        }
        const observation = {
          receivedDnsRequests: authority.requests,
          expectedDnsRequests: expected,
          forwardedRequests: 0,
          globalResolversUnchanged: JSON.stringify(dns.getServers()) === JSON.stringify(before),
          validation: 'UNVERIFIED',
          releaseGate: false,
          externalAuthorityResourcesIncluded: false,
        };
        await writeFile(
          resolve(output, 'protocol-observation.json'),
          JSON.stringify(observation, null, 2) + '\n',
          { mode: 0o600, flag: 'wx' },
        );
        assert.equal(observation.globalResolversUnchanged, true);
        verifyDnsTelemetry(profiles);
        assert.ok(
          authority.requests >= preflight,
          'Verification must reach the actual DNS authority',
        );
        if (expected !== null)
          assert.equal(
            authority.requests,
            expected,
            'DNS authority request count differs from completed calls',
          );
        if (args[0] === '--smoke')
          assert.ok(authority.requests >= 4800, 'Sampling must perform actual completed DNS work');
      },
    },
    args,
  );
  assert.ok(report.records.every((row) => row.verification.globalResolversUnchanged));
} finally {
  await authority.close();
  assert.deepEqual(dns.getServers(), before);
}
