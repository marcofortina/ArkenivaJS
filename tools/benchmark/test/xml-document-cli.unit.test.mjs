// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, access, symlink, rm } from 'node:fs/promises';
import { join, basename } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { xmlFixture } from '../xml-workload.mjs';
const privateValues = Object.values(xmlFixture);

const script = fileURLToPath(new URL('../xml-document.mjs', import.meta.url));
const root = fileURLToPath(new URL('../../../', import.meta.url));

test('XML document entry rejects unsupported campaigns and unmarked sampling before evidence allocation', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-xml-document-authority-'));
  const env = { ...process.env };
  delete env.ARKENIVA_XML_DISPOSABLE;
  try {
    for (const flag of ['--full', '--measure', '--smoke']) {
      const output = join(directory, flag.slice(2));
      await assert.rejects(
        promisify(execFile)(process.execPath, [script, flag, output], {
          env,
          timeout: 10000,
          maxBuffer: 1048576,
        }),
        (error) =>
          error.code === 1 &&
          /Use --verify or --smoke|explicitly disposable runner/.test(error.stderr),
      );
      await assert.rejects(access(output), { code: 'ENOENT' });
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('XML document evidence rejects a source-local destination even through an external parent symlink', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-xml-document-source-path-'));
  try {
    const linked = join(directory, 'source');
    await symlink(root, linked, 'dir');
    const name = 'forbidden-' + basename(directory),
      output = join(linked, name);
    await assert.rejects(
      promisify(execFile)(process.execPath, [script, '--verify', output], {
        timeout: 10000,
        maxBuffer: 1048576,
      }),
      (error) => error.code === 1 && /outside|external/.test(error.stderr),
    );
    await assert.rejects(access(join(root, name)), { code: 'ENOENT' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test(
  'Four real XML document verification profiles preserve the corpus, source integrity and unmeasured qualification',
  { timeout: 30000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-xml-document-verify-'));
    try {
      const output = join(directory, 'out');
      await promisify(execFile)(process.execPath, [script, '--verify', output], {
        timeout: 25000,
        maxBuffer: 1048576,
      });
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.equal(Object.hasOwn(report, 'profileTimeoutMs'), false);
      assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
      assert.deepEqual(report.inputs.traceSamplingRatio, {
        BASELINE: 0,
        FRAMEWORK: 0,
        STANDARD: 0.1,
        DETAILED: 1,
      });
      for (const row of report.records) {
        assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
        assert.equal(row.verification.documentsVerified, 3);
        assert.equal(row.verification.namespacePrefixesPreserved, true);
        assert.equal(row.verification.cdataAndCommentsPreserved, true);
        assert.equal(row.resource, null);
        assert.equal(row.timed, false);
        assert.deepEqual(row.records, []);
        assert.equal(row.completion, undefined);
        if (row.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(row.quality[key], 0);
      }
      assert.equal(report.collector.inputOccurrences, 0);
      for (const value of privateValues) assert.equal(encoded.includes(value), false);
      const integrity = JSON.parse(await readFile(join(output, 'source-integrity.json'), 'utf8'));
      assert.equal(integrity.unchangedAfterExecution, true);
      assert.equal(integrity.releaseGate, false);
      assert.deepEqual(integrity.sourceFilesSha256, report.inputs.sourceFilesSha256);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
