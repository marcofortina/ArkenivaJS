// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, mkdir, realpath, copyFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, basename, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test(
  'Four actual ZIP profiles retain micro timings and verify lazy8MiB pressure without extracted files',
  {
    timeout: 100000,
    skip: process.env.ARKENIVA_COMPRESSION_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-zip-pressure-'));
    try {
      let retained;
      const requested = process.env.ARKENIVA_ZIP_TEST_EVIDENCE_DIRECTORY;
      if (requested !== undefined) {
        assert.equal(resolve(requested), requested);
        retained = resolve(await realpath(dirname(requested)), basename(requested));
        const root = await realpath(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(retained, { mode: 0o700 });
      }
      const output = join(directory, 'out');
      await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../compression-zip.mjs', import.meta.url)), '--smoke', output],
        {
          timeout: 90000,
          maxBuffer: 1048576,
        },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.inputs.largePressureSupported, true);
      assert.equal(report.records.length, 4);
      assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      const archives = new Set();
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.equal(row.completion.sampledOperations, 200);
        for (const record of row.records) assertRawLatencySamples(record);
        const pressure = row.completion.largePressureProbe;
        assert.equal(pressure.publicLaneHealthyAfterEachProbe, true);
        assert.equal(pressure.lifecycleIncludesFixtureEncodingAndValidation, true);
        assert.equal(pressure.exactTotalMemoryOrStandaloneCodecCostClaim, false);
        for (const value of [pressure.createZip, pressure.iterateZip]) {
          assert.equal(value.uncompressedBytes, 8388608);
          assert.ok(value.compressedBytes > 65536 && value.compressedBytes <= 16777216);
          assert.ok(value.firstOutputByteMs >= 0 && value.streamElapsedMs > 0);
          assert.equal(value.producerPullsAtPlateau, value.producerPullsAfterHold);
          assert.equal(value.producerFinishedDuringHold, false);
          assert.ok(value.observedConsumerHoldMs >= 50);
          assert.equal(value.completeContentVerified, true);
          assert.equal(value.plaintextCollected, false);
          assert.equal(value.filesWritten, 0);
          assert.equal(value.opaqueCodecBufferBytes, null);
        }
        const created = pressure.createZip;
        assert.equal(created.producer.bytes, 8388608);
        assert.equal(created.producer.pulls, 2048);
        assert.equal(created.producer.retired, true);
        assert.ok(created.producerPullsAtPlateau > 0 && created.producerPullsAtPlateau < 2048);
        assert.equal(created.ownedValidationArchiveBytes, created.compressedBytes);
        const read = pressure.iterateZip;
        assert.equal(read.inputFullyBufferedBeforeFirstEntry, true);
        assert.equal(read.ownedFixtureArchiveBytes, read.compressedBytes);
        assert.equal(read.outputBoundaryProducer.retired, true);
        assert.equal(read.outputBoundaryProducer.bytes, 8388608);
        assert.ok(read.firstEntryMs >= 0 && read.fixturePreparationMs > 0);
        archives.add(read.inputArchiveSha256);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        if (row.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(row.quality[key], 0);
      }
      assert.equal(archives.size, 1);
      const integrity = JSON.parse(await readFile(join(output, 'source-integrity.json'), 'utf8'));
      assert.equal(integrity.unchangedAfterExecution, true);
      if (retained)
        for (const name of ['report.json', 'source-integrity.json'])
          await copyFile(join(output, name), join(retained, name), constants.COPYFILE_EXCL);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
