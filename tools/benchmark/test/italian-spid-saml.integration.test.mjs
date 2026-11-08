// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createItalianSpidSamlFixture } from '../italian-spid-saml-fixture.mjs';
import { runSupervisedWorker } from '../supervised-resources.mjs';
import { retainedItalianEidEvidence } from '../italian-eid-diagnostics.mjs';

const worker = new URL('../italian-spid-saml-worker.mjs', import.meta.url);

test(
  'Actual native SPID SAML supervised worker retains exact paced operations and retires physical children',
  { timeout: 30000 },
  async () => {
    const authority = await createItalianSpidSamlFixture();
    try {
      const { message, resource } = await runSupervisedWorker(
        worker,
        {
          mode: 'BASELINE',
          fixture: authority.fixture,
          rate: 1,
          concurrency: 1,
          warmupSeconds: 0,
          measuredSeconds: 1,
        },
        { timeoutMs: 25000, trustAnchorFile: authority.fixture.caFile },
      );
      assert.equal(message.ok, true);
      assert.equal(message.report.measured.offered, 1);
      assert.equal(message.report.measured.completed, 1);
      assert.equal(message.report.measured.rawLatencyMs.length, 1);
      assert.equal(message.report.measured.errors, 0);
      assert.equal(message.report.independent.signedRedirects, 1);
      assert.equal(message.report.independent.issuedResponses, 1);
      assert.equal(message.report.independent.canonicalTokens, 0);
      assert.equal(resource.allChildrenWaited, true);
      assert.equal(resource.remainingOwnedProcesses, 0);
      assert.equal(authority.observations().issuedResponses, 2);
    } finally {
      await authority.close();
    }
  },
);

/** Bootstrap denial needs real trusted-fixture activity, never a generic setup failure. */
function assertBootstrapDenial(control, message, observed) {
  const expected = {
    rpActive: { metadataRequests: 1, statusRequests: 1, providerFailures: 0 },
    idpActive: { metadataRequests: 2, statusRequests: 2, providerFailures: 0 },
    storage: { metadataRequests: 0, statusRequests: 0, providerFailures: 1 },
  }[control];
  assert.ok(expected);
  assert.equal(message.ok, false);
  assert.equal(message.report.stage, 'setup');
  assert.equal(message.report.diagnostic.stage, 'unknown');
  assert.equal(message.report.diagnostic.errorCode, 'other');
  assert.deepEqual(message.report.diagnostic.counters, {});
  for (const [name, value] of Object.entries(expected)) assert.equal(observed[name], value);
  for (const name of ['signedRedirects', 'issuedResponses', 'canonicalTokens', 'activeRequests'])
    assert.equal(observed[name], 0);
}

test('Bootstrap denial assertions reject missing-module setup failures with zero fixture activity', () => {
  const missingModule = {
    ok: false,
    report: { stage: 'setup', diagnostic: { stage: 'unknown', errorCode: 'other', counters: {} } },
  };
  const zeroActivity = {
    metadataRequests: 0,
    statusRequests: 0,
    providerFailures: 0,
    signedRedirects: 0,
    issuedResponses: 0,
    canonicalTokens: 0,
    activeRequests: 0,
  };
  for (const control of ['rpActive', 'idpActive', 'storage'])
    assert.throws(() => assertBootstrapDenial(control, missingModule, zeroActivity), {
      code: 'ERR_ASSERTION',
    });
});

for (const control of [
  'rpActive',
  'idpActive',
  'storage',
  'authority',
  'tamper',
  'wrongAudience',
  'wrongAssurance',
])
  test(
    `Public SPID SAML rejects ${control} before publishing a canonical identity`,
    { timeout: 30000 },
    async () => {
      const authority = await createItalianSpidSamlFixture();
      try {
        authority.control[control] = ['tamper', 'wrongAudience', 'wrongAssurance'].includes(
          control,
        );
        const { message, resource } = await runSupervisedWorker(
          worker,
          {
            mode: 'FRAMEWORK',
            fixture: authority.fixture,
            rate: 1,
            concurrency: 1,
            warmupSeconds: 0,
            measuredSeconds: 0,
          },
          { timeoutMs: 25000, trustAnchorFile: authority.fixture.caFile },
        );
        assert.equal(message.ok, false);
        if (['rpActive', 'idpActive', 'storage'].includes(control)) {
          assertBootstrapDenial(control, message, authority.observations());
        } else {
          assert.equal(
            message.report.stage,
            'controls',
            'An unrelated setup failure is not an authentication denial',
          );
          assert.equal(
            message.report.diagnostic.stage,
            ['tamper', 'wrongAudience', 'wrongAssurance'].includes(control)
              ? 'protocol-consume'
              : 'begin',
          );
          assert.ok(
            message.report.diagnostic.counters.authorizations >= 1,
            'The actual application authority must execute before the rejected control',
          );
          if (['rpActive', 'idpActive'].includes(control))
            assert.ok(
              message.report.diagnostic.counters.statusRequests > 0,
              'The actual federation status must be consulted',
            );
        }
        assert.equal(authority.observations().canonicalTokens, 0);
        assert.equal(
          authority.observations().issuedResponses,
          ['tamper', 'wrongAudience', 'wrongAssurance'].includes(control) ? 1 : 0,
        );
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
      } finally {
        await authority.close();
      }
    },
  );

async function environmentFile(root) {
  const read = (name) =>
      readFile('/sys/fs/cgroup/' + name, 'utf8').then(
        (text) => text.trim(),
        () => null,
      ),
    cpu = await read('cpu.max'),
    [quota, period] = cpu?.split(' ') ?? [],
    memory = await read('memory.max'),
    pids = await read('pids.max'),
    file = join(root, 'runner.json');
  await writeFile(
    file,
    JSON.stringify({
      runnerType: 'shared-host',
      imageDigest: null,
      cpuQuota: quota && quota !== 'max' ? Number(quota) / Number(period) : null,
      memoryLimitBytes: memory && memory !== 'max' ? Number(memory) : null,
      pidsLimit: pids && pids !== 'max' ? Number(pids) : null,
    }),
    { flag: 'wx', mode: 0o600 },
  );
  return file;
}

for (const operation of ['--verify', '--smoke'])
  test(
    `Public SPID SAML ${operation} reconciles all four profiles, real exports and independent signed issuer counters`,
    { timeout: 150000 },
    async (t) => {
      const root = await mkdtemp(join(tmpdir(), 'arkenivajs-spid-saml-test-'));
      try {
        const environment = await environmentFile(root),
          output = join(root, 'evidence');
        try {
          await promisify(execFile)(
            process.execPath,
            [
              fileURLToPath(new URL('../italian-spid-saml.mjs', import.meta.url)),
              operation,
              '--output',
              output,
              '--environment',
              environment,
            ],
            {
              timeout: 130000,
              maxBuffer: 65536,
              env: { ...process.env, ARKENIVA_EID_BENCHMARK_DISPOSABLE: '1' },
            },
          );
        } catch (error) {
          t.diagnostic(
            JSON.stringify({
              kind: 'spid-saml-cli-failure',
              processExitCode: typeof error.code === 'number' ? error.code : null,
              stderr:
                error.stderr ===
                'The SPID SAML comparison failed; inspect retained private observations\n'
                  ? error.stderr
                  : 'unexpected-output-refused',
              stdoutBytes: Buffer.byteLength(error.stdout ?? ''),
              evidence: await retainedItalianEidEvidence(output, [
                'owned-upstream-subject',
                'owned-canonical-subject',
                'owned-tenant',
              ]),
            }),
          );
          assert.fail(
            'The SPID SAML CLI failed; safe observations are retained in the test reporter',
          );
        }
        t.diagnostic(
          JSON.stringify({
            kind: 'spid-saml-cli-evidence',
            evidence: await retainedItalianEidEvidence(output, [
              'owned-upstream-subject',
              'owned-canonical-subject',
              'owned-tenant',
            ]),
          }),
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          expectedPerMode = operation === '--verify' ? 1 : 4;
        assert.equal(report.measured, false);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(
          report.timed,
          report.profiles.some((profile) => profile.timed),
        );
        for (const profile of report.profiles) {
          assert.equal(profile.measured, false);
          assert.equal(profile.classification, 'FUNCTIONAL_PROBE');
          assert.equal(
            profile.timed,
            Boolean(
              profile.record.rawLatencyMs.length ||
              profile.measuredResource?.elapsedMs > 0 ||
              profile.parentResource?.elapsedMs > 0,
            ),
          );
          assert.equal(profile.releaseGate, false);
        }
        assert.equal(report.normativeProfileDuration, false);
        assert.equal(report.policyEquivalentBaseline, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.profiles.length, 4);
        assert.deepEqual(report.profiles.map((row) => row.mode).sort(), [
          'BASELINE',
          'DETAILED',
          'FRAMEWORK',
          'STANDARD',
        ]);
        assert.equal(report.independent.signedRedirects, expectedPerMode * 4);
        assert.equal(report.independent.issuedResponses, expectedPerMode * 4);
        assert.equal(report.independent.canonicalTokens, expectedPerMode * 3);
        assert.equal(report.independent.providerFailures, 0);
        assert.equal(report.independent.activeRequests, 0);
        assert.ok(report.independent.metadataRequests > 0 && report.independent.statusRequests > 0);
        for (const row of report.profiles) {
          assert.equal(row.record.offered, operation === '--verify' ? 0 : 2);
          assert.equal(row.record.completed, row.record.offered);
          assert.equal(row.record.errors, 0);
          assert.equal(row.record.rawLatencyMs.length, row.record.offered);
          assert.equal(row.processTreeResource.allChildrenWaited, true);
          assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
          assert.equal(row.measuredResource.gcDelivery.observerDisconnected, true);
          assert.equal(row.measuredResource.gcDelivery.drainedEventLoopTurns, 2);
        }
        assert.doesNotMatch(
          encoded,
          /owned-upstream-subject|owned-canonical-subject|owned-tenant|SAMLRequest|SAMLResponse|<saml|-----BEGIN [A-Z ]*PRIVATE KEY-----/,
        );
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
  );
