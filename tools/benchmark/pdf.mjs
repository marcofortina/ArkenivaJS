// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { pdfWindowOperations } from './pdf-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { pdfFixture, pdfSettings } from './pdf-workload.mjs';
import { pdfInspectDescriptor, pdfInspectExpected, pdfInspectBase64 } from './pdf-fixture.mjs';

const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, pdfWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'PDF offers require one checked inspection');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared PDF comparison mode with a fresh absolute external report directory',
);
assert.ok(
  (!checkedWindow && args[0] !== '--smoke') ||
    process.env.ARKENIVA_PDF_BENCHMARK_DISPOSABLE === '1',
  checkedWindow
    ? 'PDF windows require an explicitly disposable measurement environment'
    : 'PDF smoke requires an explicitly disposable measurement environment',
);
await runPureComparison(
  {
    scenarioId: 'pdf-native-document-interoperability',
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    sustainedOperations: pdfWindowOperations,
    superviseProcessTree: true,
    ...(checkedWindow
      ? { resourceProfile: 'sustained', profileTimeoutMs: plan.measured ? 300000 : 30000 }
      : { profileTimeoutMs: 90000 }),
    fixture: checkedWindow ? { ...pdfFixture, checkedWindow: true } : pdfFixture,
    privacyValues: [
      ...Object.values(pdfFixture),
      pdfInspectExpected.author,
      'owned-pdf-fixture',
      pdfInspectBase64,
    ],
    privacyField: 'inputOccurrences',
    worker: new URL('./pdf-worker.mjs', import.meta.url),
    inputs: {
      nativeBackend: 'pdf-lib@1.17.1 and pdfjs-dist@6.4.299',
      operations: ['create', 'inspect', 'extractText', 'addText', 'merge'],
      mergedPages: 3,
      font: 'Helvetica',
      concurrency: 1,
      samplingSupported: true,
      measuredOperation: 'inspect-fixed-one-page-pdf',
      fixedInspectInput: pdfInspectDescriptor,
      measuredIterations: checkedWindow ? null : 100,
      excludedWarmupIterations: checkedWindow ? null : 20,
      retainedReportByteLimit: checkedWindow ? null : 262144,
      ...(checkedWindow
        ? {
            maximumPrivateInspectionBytesPerOffer: 2048,
            traceSamplingRatio: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
          }
        : {}),
      resourceLimits: pdfSettings,
      ...(args[0] === '--smoke' ? { supervisedProfileTimeoutMs: 90000 } : {}),
    },
    observationCoverage: checkedWindow
      ? 'One actual fixed-document metadata result per offer; exact pages, signature/encryption flags and private title/author checked outside the inner inspection timer. Incremental report hashing retains no growing metadata corpus. Completion independently verifies document metadata and text through existing PDFLib/PDFJS backends. STANDARD/DETAILED sampling is .1/1.'
      : 'Native/public searchable document interoperability, actual metadata/text geometry, rotated text and merged page order in four isolated profiles; actual SDK exports exclude text and metadata.',
    limitations: checkedWindow
      ? 'Small fixed inactive unsigned PDF. Native and isolated public policy, limits and buffering differ. Complete offered-call timings and resources include report validation; inner samples end before this validation. Independent completion checks are included in supervised lifecycle resources outside measured worker windows. No complete-policy equivalence, write/extract timing, rendering/OCR, exact peak memory or opaque buffers, calibrated capacity/overhead, repeated campaign, soak or release claim.'
      : 'Small unsigned inactive synthetic documents and standard font only. Only fixed one-page inspection is measured; other operations remain functional verification. Native baseline uses the same pinned libraries but omits framework complete signature/active-content policy, child isolation, limits and lifecycle. Per-operation latency includes real metadata inspection and bounded report/assertion cost; warmup samples are excluded. Separate whole-supervised-lifecycle CPU/RSS includes Node bridge/worker/native children, startup, verification, warmup, measurement, independent completion checks, export and cleanup; Python observer and parent/collector are excluded. Standard/detailed samplingRatio=1 is diagnostic sampling, not a normal production budget. No Unicode-font, hostile-PDF, OCR, rendering, signature-preservation, calibrated observer overhead, matched open-loop load, confidence interval, release budget, five repetitions, one-hour soak or complete PDF performance acceptance.',
  },
  args,
);
