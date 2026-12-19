// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile, realpath } from 'node:fs/promises';
import { resolve, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runPureComparison } from './pure-comparison.mjs';
import { xmlFixture, xmlSettings } from './xml-workload.mjs';
import { xmlDocumentFixture } from './xml-document-workload.mjs';

const args = process.argv.slice(2);
assert.ok(
  args.length === 2 && ['--verify', '--smoke'].includes(args[0]),
  'Use --verify or --smoke OUTPUT',
);
const measured = args[0] === '--smoke';
if (measured)
  assert.equal(
    process.env.ARKENIVA_XML_DISPOSABLE,
    '1',
    'XML document sampling requires an explicitly disposable runner',
  );
const requested = resolve(args[1]);
assert.equal(args[1], requested, 'The XML document report path must be absolute and normalized');
const directory = resolve(await realpath(dirname(requested)), basename(requested));
const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  names = [
    'pnpm-lock.yaml',
    'tools/benchmark/package.json',
    ...[
      'xml-document',
      'xml-document-worker',
      'xml-document-workload',
      'xml-workload',
      'xml-xsd',
    ].map((name) => 'tools/benchmark/' + name + '.mjs'),
    ...[
      'index',
      'contracts',
      'settings',
      'runtime',
      'worker',
      'service',
      'backend',
      'validation',
      'observation',
      'xsd',
    ].map((name) => 'packages/data-xml/src/' + name + '.ts'),
  ],
  hashes = async () =>
    Object.fromEntries(
      await Promise.all(
        names.map(async (name) => [
          name,
          createHash('sha256')
            .update(await readFile(resolve(root, name)))
            .digest('hex'),
        ]),
      ),
    ),
  sourceFilesSha256 = await hashes(),
  fixture = xmlDocumentFixture();
const report = await runPureComparison(
  {
    scenarioId: 'xml-ordered-document-comparison',
    observeCoordinatorResources: measured,
    superviseProcessTree: true,
    ...(measured ? { profileTimeoutMs: 120000 } : {}),
    fixture: xmlFixture,
    privacyValues: [...Object.values(xmlFixture), fixture.source, JSON.stringify(fixture.document)],
    privacyField: 'inputOccurrences',
    worker: new URL('./xml-document-worker.mjs', import.meta.url),
    inputs: {
      operations: ['parse-ordered-document', 'stringify-ordered-document'],
      nativeBackend: 'fast-xml-parser5.12.1 and saxes6.0.0',
      inputBytes: Buffer.byteLength(fixture.source),
      inputSha256: createHash('sha256').update(fixture.source).digest('hex'),
      samplesPerOperation: measured ? 100 : null,
      warmupCallbacksPerOperation: measured ? 20 : null,
      traceSamplingRatio: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      concurrency: 1,
      resourceLimits: xmlSettings,
      maximumRetainedResultBytes: 131072,
      sourceFilesSha256,
    },
    observationCoverage:
      'Complete ordered XML parsing and serialization with mixed content, prefixes, leading zeros, Unicode/entities, CDATA and comments. Bounded private results are independently checked after timing. Ordinary STANDARD0.1 and DETAILED1 SDK profiles and supervised process lifecycle accounting.',
    limitations:
      'Small fixed self-contained document only, no XSD or streaming claim. Parser samples include result normalization, comparison and private capture; writer samples include immutable-input and bounded-capture checks. Native syntax/namespace validation and DTD rejection omit the complete facade security, Worker-thread isolation, cancellation and admission policy. Lifecycle resources include independent result parsing and startup, exports and cleanup; Node Worker threads share process accounting. The resource window does not isolate codec cost or exact memory peaks. No calibrated policy-equivalent overhead, repetitions, one-hour soak or release acceptance claim.',
  },
  [args[0], directory],
);
assert.deepEqual(
  await hashes(),
  sourceFilesSha256,
  'XML document comparison sources changed during execution',
);
await writeFile(
  resolve(directory, 'source-integrity.json'),
  JSON.stringify(
    { sourceFilesSha256, unchangedAfterExecution: true, releaseGate: false },
    null,
    2,
  ) + '\n',
  { mode: 0o600, flag: 'wx' },
);
assert.equal(report.releaseGate, false);
