// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fork, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, access } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createItalianEidFixture } from '../italian-eid-fixture.mjs';
import { runSupervisedWorker } from '../supervised-resources.mjs';
import { createServer } from 'node:http';
import {
  italianEidIdentityMetrics,
  assertItalianEidEvidence,
  assertItalianEidMetricOnlyTracing,
} from '../italian-eid-sustained.mjs';
import { italianEidDiagnostic, retainedItalianEidEvidence } from '../italian-eid-diagnostics.mjs';

async function childProfile(authority, mode) {
  const child = fork(new URL('../italian-eid-worker.mjs', import.meta.url), [], {
    execArgv: [],
    env: {
      NODE_ENV: 'test',
      LANG: 'C.UTF-8',
      TZ: 'UTC',
      PATH: process.env.PATH,
      TMPDIR: tmpdir(),
      NODE_EXTRA_CA_CERTS: authority.fixture.caFile,
    },
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  });
  let diagnostics = '';
  child.stderr.on('data', (data) => {
    if (diagnostics.length < 16384) diagnostics += data.toString();
  });
  const message = new Promise((resolve, reject) => {
    child.once('message', resolve);
    child.once('error', reject);
  });
  const closed = new Promise((resolve) => child.once('close', resolve));
  const timer = setTimeout(() => child.kill('SIGKILL'), 30000);
  try {
    child.send({ mode, fixture: authority.fixture, measure: false });
    const result = await Promise.race([
      message,
      closed.then(() => {
        throw new Error('The eID child closed before its receipt: ' + diagnostics);
      }),
    ]);
    return { result, code: await closed };
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill('SIGKILL');
  }
}

for (const system of ['spid', 'cie']) {
  test(
    `Public ${system} paced profiles export actual authenticated observations without private fields or surviving children`,
    { timeout: 90000 },
    async (t) => {
      const authority = await createItalianEidFixture(system),
        bodies = [];
      let errors = 0;
      const collector = createServer((request, response) => {
        void (async () => {
          assert.equal(request.method, 'POST');
          assert.ok(['/v1/metrics', '/v1/traces'].includes(request.url));
          let bytes = 0;
          const chunks = [];
          for await (const chunk of request) {
            bytes += chunk.length;
            assert.ok(bytes <= 1048576);
            chunks.push(chunk);
          }
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          assertItalianEidEvidence(body, authority.privacyValues);
          assert.ok(bodies.length < 256);
          bodies.push(body);
          response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
        })().catch(() => {
          errors++;
          if (!response.headersSent) response.writeHead(500);
          response.end('{}');
        });
      });
      try {
        await new Promise((done, reject) => {
          collector.once('error', reject);
          collector.listen(0, '127.0.0.1', done);
        });
        const endpoint = 'http://127.0.0.1:' + collector.address().port;
        for (const mode of ['FRAMEWORK', 'STANDARD', 'DETAILED']) {
          bodies.length = 0;
          const { message, resource } = await runSupervisedWorker(
            new URL('../italian-eid-sustained-worker.mjs', import.meta.url),
            {
              mode,
              fixture: authority.fixture,
              endpoint,
              rate: 1,
              concurrency: 1,
              warmupSeconds: 0,
              measuredSeconds: 1,
            },
            { timeoutMs: 25000, trustAnchorFile: authority.fixture.caFile },
          );
          t.diagnostic(
            JSON.stringify({
              kind: 'eid-worker-observation',
              mode,
              diagnostic:
                message.report.diagnostic ??
                italianEidDiagnostic(message.report.stage, undefined, authority.observations()),
            }),
          );
          assert.equal(message.ok, true);
          assert.equal(message.report.measured.offered, 1);
          assert.equal(message.report.measured.completed, 1);
          assert.equal(message.report.measuredResource.gcDelivery.observerDisconnected, true);
          assert.equal(message.report.measuredResource.gcDelivery.drainedEventLoopTurns, 2);
          assert.equal(message.report.independent.acceptedTokens, 1);
          assert.equal(message.report.independent.canonicalTokens, 1);
          assert.equal(resource.allChildrenWaited, true);
          assert.equal(resource.remainingOwnedProcesses, 0);
          assert.equal(errors, 0);
          if (mode === 'FRAMEWORK') {
            assert.equal(bodies.length, 0);
            assert.equal(message.report.quality, null);
          } else {
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(message.report.quality[key], 0);
            const observations = italianEidIdentityMetrics(bodies, system),
              name = system === 'spid' ? 'spid.handshakes' : 'cie.authentication.duration';
            assert.equal(
              observations
                .filter((point) => point.name === name)
                .reduce((count, point) => count + point.count, 0),
              5,
            );
            assertItalianEidMetricOnlyTracing(message.report.quality, bodies);
          }
        }
        assert.equal(authority.observations().canonicalTokens, 6);
        assert.equal(authority.observations().acceptedTokens, 6);
        assert.equal(authority.observations().providerFailures, 0);
      } finally {
        collector.closeAllConnections();
        if (collector.listening) await new Promise((done) => collector.close(done));
        await authority.close();
      }
    },
  );
  for (const control of ['rpActive', 'storage', 'authority', 'tamperIdToken']) {
    test(
      `Public ${system} rejects ${control} failure without canonical identity publication`,
      { timeout: 30000 },
      async () => {
        const authority = await createItalianEidFixture(system);
        try {
          authority.control[control] = control === 'tamperIdToken';
          const { result, code } = await childProfile(authority, 'FRAMEWORK');
          assert.equal(code, 1);
          assert.deepEqual(result, { ok: false });
          const counts = authority.observations();
          assert.equal(counts.canonicalTokens, 0);
          assert.equal(counts.userInfoRequests, 0);
          assert.equal(counts.acceptedTokens, control === 'tamperIdToken' ? 1 : 0);
          if (control !== 'tamperIdToken') assert.equal(counts.tokenRequests, 0);
        } finally {
          await authority.close();
        }
      },
    );
  }
  test(
    `Actual native ${system} sustained worker preserves offered samples, issuer counters and physical retirement`,
    { timeout: 30000 },
    async () => {
      const authority = await createItalianEidFixture(system);
      try {
        const { message, resource } = await runSupervisedWorker(
          new URL('../italian-eid-sustained-worker.mjs', import.meta.url),
          {
            mode: 'BASELINE',
            fixture: authority.fixture,
            rate: 2,
            concurrency: 1,
            warmupSeconds: 0,
            measuredSeconds: 1,
          },
          { timeoutMs: 25000, trustAnchorFile: authority.fixture.caFile },
        );
        assert.equal(message.ok, true);
        assert.equal(message.report.stage, 'complete');
        assert.equal(message.report.measured.offered, 2);
        assert.equal(message.report.measured.completed, 2);
        assert.equal(message.report.measured.rawLatencyMs.length, 2);
        assert.equal(message.report.measured.errors, 0);
        assert.equal(message.report.independent.acceptedTokens, 2);
        assert.equal(message.report.independent.userInfoRequests, 2);
        assert.equal(message.report.quality, null);
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(authority.observations().acceptedTokens, 3);
        assert.equal(authority.observations().canonicalTokens, 0);
      } finally {
        await authority.close();
      }
    },
  );
  test(
    `Actual native ${system} OIDC verifies signed request, PKCE, encrypted UserInfo and one-use callback`,
    { timeout: 30000 },
    async () => {
      const before = process.env.NODE_EXTRA_CA_CERTS,
        authority = await createItalianEidFixture(system);
      try {
        const { result, code } = await childProfile(authority, 'BASELINE');
        assert.equal(code, 0);
        assert.equal(result.ok, true);
        assert.equal(result.result.verification.singleUseCallback, true);
        assert.equal(result.result.verification.canonicalFrameworkIdentity, false);
        assert.equal(result.result.verification.policyEquivalentBaseline, false);
        const counts = authority.observations();
        assert.equal(counts.signedRequests, 1);
        assert.equal(counts.tokenRequests, 1);
        assert.equal(counts.acceptedTokens, 1);
        assert.equal(counts.userInfoRequests, 1);
        assert.equal(counts.canonicalTokens, 0);
        assert.equal(counts.pendingCodes, 0);
        assert.equal(counts.providerFailures, 0);
        assert.equal(process.env.NODE_EXTRA_CA_CERTS, before);
      } finally {
        await authority.close();
      }
      await assert.rejects(access(authority.fixture.caFile), { code: 'ENOENT' });
    },
  );
  test(
    `Actual native ${system} rejects a tampered signed ID Token before UserInfo or canonical mapping`,
    { timeout: 30000 },
    async () => {
      const authority = await createItalianEidFixture(system);
      try {
        authority.control.tamperIdToken = true;
        const { result, code } = await childProfile(authority, 'BASELINE');
        assert.equal(code, 1);
        assert.deepEqual(result, { ok: false });
        const counts = authority.observations();
        assert.equal(counts.acceptedTokens, 1);
        assert.equal(counts.userInfoRequests, 0);
        assert.equal(counts.canonicalTokens, 0);
      } finally {
        await authority.close();
      }
    },
  );
  test(
    `Public ${system} four-profile comparison preserves actual federation, canonical authority and private SDK exports`,
    { timeout: 150000 },
    async (t) => {
      const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-eid-comparison-'));
      try {
        const reportDirectory = join(directory, system);
        try {
          await promisify(execFile)(
            process.execPath,
            [
              fileURLToPath(new URL('../italian-eid.mjs', import.meta.url)),
              '--verify',
              system + '-oidc',
              reportDirectory,
            ],
            { timeout: 120000, maxBuffer: 65536 },
          );
        } catch (error) {
          t.diagnostic(
            JSON.stringify({
              kind: 'eid-cli-failure',
              processExitCode: typeof error.code === 'number' ? error.code : null,
              stderr:
                error.stderr ===
                'The Italian eID comparison failed; inspect retained private observations\n'
                  ? error.stderr
                  : 'unexpected-output-refused',
              stdoutBytes: Buffer.byteLength(error.stdout ?? ''),
              evidence: await retainedItalianEidEvidence(reportDirectory, [
                'owned-upstream-subject',
                'owned-canonical-subject',
                'owned-tenant',
              ]),
            }),
          );
          assert.fail(
            'The Italian eID CLI failed; safe observations are retained in the test reporter',
          );
        }
        t.diagnostic(
          JSON.stringify({
            kind: 'eid-cli-evidence',
            evidence: await retainedItalianEidEvidence(reportDirectory, [
              'owned-upstream-subject',
              'owned-canonical-subject',
              'owned-tenant',
            ]),
          }),
        );
        const encoded = await readFile(join(reportDirectory, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        const observed = JSON.parse(
          await readFile(join(reportDirectory, 'protocol-observation.json'), 'utf8'),
        );
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.deepEqual(report.records.map((row) => row.mode).sort(), [
          'BASELINE',
          'DETAILED',
          'FRAMEWORK',
          'STANDARD',
        ]);
        assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
        for (const row of report.records) {
          assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
          assert.equal(row.verification.singleUseCallback, true);
          assert.equal(row.verification.canonicalFrameworkIdentity, row.mode !== 'BASELINE');
          assert.equal(row.completion.policyEquivalentBaseline, false);
        }
        assert.equal(observed.tokenRequests, 4);
        assert.equal(observed.acceptedTokens, 4);
        assert.equal(observed.userInfoRequests, 4);
        assert.equal(observed.canonicalTokens, 3);
        assert.equal(observed.pendingCodes, 0);
        assert.equal(observed.activeRequests, 0);
        assert.equal(observed.providerFailures, 0);
        assert.ok(observed.metadataRequests > 0 && observed.statusRequests > 0);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.doesNotMatch(
          encoded,
          /owned-canonical-subject|owned-upstream-subject|owned-tenant|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\./,
        );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
  );
}
