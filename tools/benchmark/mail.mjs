// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { runPureComparison } from './pure-comparison.mjs';
import { startMailFixture } from './mail-fixture.mjs';
import { mailPrivateValues } from './mail-workload.mjs';
import { mailWindowOperations } from './mail-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, mailWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'SMTP offers require one completed submission');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory; full SMTP campaigns remain separate',
);
const measured = args[0] === '--smoke';
if (measured || checkedWindow)
  assert.equal(
    process.env.ARKENIVA_MAIL_BENCHMARK_DISPOSABLE,
    '1',
    'SMTP smoke measurements require an explicitly disposable runner',
  );
const authority = await startMailFixture(
  checkedWindow
    ? {
        checkedWindow: true,
        receiptsPerProfile: 2 + plan.rate * (plan.warmupSeconds + plan.steadySeconds),
      }
    : undefined,
);
const verifyProtocol = async (records) => {
  await authority.quiescent();
  authority.verifyReceipts(records.map((row) => row.completion));
  const expectedAccepted = records.reduce((sum, row) => sum + row.completion.totalReceipts, 0),
    expectedAttachments = records.reduce(
      (sum, row) => sum + row.completion.expectedAttachmentBytes,
      0,
    );
  assert.equal(authority.state.acceptedMessages, expectedAccepted);
  assert.equal(authority.state.attachmentBytes, expectedAttachments);
  assert.equal(authority.state.envelopeRecipients, expectedAccepted);
  assert.equal(authority.state.mimeRecipients, expectedAccepted);
  for (const key of ['failedMessages', 'activeMessages', 'activeConnections'])
    assert.equal(authority.state[key], 0);
  assert.equal(authority.state.connectionsOpened, authority.state.connectionsClosed);
  assert.ok(authority.state.authentications >= 4);
  assert.equal(authority.state.secureSessions, authority.state.authentications);
  return { ...authority.state, releaseGate: false };
};
try {
  let checkedProtocol;
  const report = await runPureComparison(
    {
      sustainedOperations: mailWindowOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion(records) {
              checkedProtocol = await verifyProtocol(records);
            },
          }
        : {}),
      scenarioId: 'mail-native-functional-comparison',
      observeCoordinatorResources: measured || checkedWindow,
      fixture: authority.fixture,
      trustAnchorFile: authority.trustAnchorFile,
      privacyValues: [
        ...mailPrivateValues,
        authority.fixture.credential,
        authority.trustAnchorFile,
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./mail-worker.mjs', import.meta.url),
      inputs: {
        operations: ['verifyTransport', 'send'],
        nativeBackend: 'nodemailer10.2.1',
        ownedSmtpServer: true,
        mandatoryStartTls: true,
        streamedAttachmentBytes: 6,
        samplingSupported: true,
        scenarios: ['smtp-accepted-streamed-attachment'],
        measuredSamplesPerScenario: measured ? 100 : null,
        warmupCallbacksPerScenario: measured ? 20 : null,
        traceSamplingRatio: {
          BASELINE: 0,
          FRAMEWORK: 0,
          STANDARD: checkedWindow ? 0.1 : 1,
          DETAILED: 1,
        },
        concurrency: 1,
      },
      observationCoverage: checkedWindow
        ? 'Every offered callback submits one fresh single-pass attachment through actual STARTTLS SMTP and checks the accepted result. Independent bounded MIME parsing verifies exact envelope, recipients, content and attachment bytes before SMTP acceptance. Binary receipt hashes have fixed capacity; ordered aggregate receipt digests, counters and physical session retirement must reconcile before the final report. STANDARD/DETAILED sampling is .1/1.'
        : 'Actual owned SMTP verification, STARTTLS authentication and MIME receipt in four isolated profiles; actual standard/detailed exports checked without addresses, content or credentials. Explicit smoke retains actual Tinybench SMTP acceptance latency samples. Independent bounded MIME capture verifies sender, recipient, content, attachment bytes and aggregate receipt integrity against actual callback counts; physical server sessions/parser tasks retire before success. STANDARD and DETAILED both use diagnostic trace sampling1.',
      limitations: checkedWindow
        ? 'SMTP acceptance is not recipient delivery. The owned local STARTTLS server and its independent MIME/receipt validation cost are awaited by the client; parent server CPU/memory is excluded from client worker/supervised lifecycle resources. Native Nodemailer omits complete framework policy and secret rotation. Fixed valid corpus only; no calibrated capacity, policy-equivalent overhead, repeated campaign, soak or release claim.'
        : 'Fixed valid MIME corpus only; bare Nodemailer omits framework policy and secret-provider rotation. SMTP acceptance is not delivery. Timed latency awaits actual SMTP acceptance after independent MIME validation. CPU/RSS covers the complete client worker process, excluding the external SMTP server and MIME parser, certificate setup and server socket resources. STANDARD uses diagnostic sampling1 rather than normal production sampling. No recipient delivery, exactly-once submission, complete client/server pipeline cost, policy-equivalent overhead, calibrated budget, confidence interval, repeated campaign or soak acceptance.',
    },
    args,
  );
  const protocol = checkedWindow ? checkedProtocol : await verifyProtocol(report.records);
  await writeFile(
    resolve(plan?.output ?? args[1], 'protocol-observation.json'),
    JSON.stringify(protocol, null, 2) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  await authority.close();
}
