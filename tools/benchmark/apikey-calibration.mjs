// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFile, writeFile, realpath, mkdir } from 'node:fs/promises';
import { resolve, dirname, basename, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  parseApiKeyCalibrationArguments,
  collectApiKeyCalibrationCandidates,
} from './apikey-calibration-policy.mjs';

/** Run only predeclared candidates; each awaited run closes its fixture and every verifier worker. */
export async function runApiKeyCalibration(args) {
  const plan = parseApiKeyCalibrationArguments(args);
  assert.equal(
    process.env.ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE,
    '1',
    'API-key calibration requires an explicitly disposable runner',
  );
  assert.equal(
    process.env.ARKENIVA_POSTGRES_DISPOSABLE,
    '1',
    'An owned disposable PostgreSQL fixture is required',
  );
  assert.ok(
    typeof process.env.DATABASE_URL === 'string' && process.env.DATABASE_URL.length > 0,
    'The owned PostgreSQL configuration is required',
  );
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    output = resolve(await realpath(dirname(plan.output)), basename(plan.output));
  assert.ok(
    output !== root && !output.startsWith(root + sep),
    'Calibration evidence must remain outside the source repository',
  );
  await mkdir(output, { mode: 0o700 });
  const { runApiKeyBenchmark, apiKeyBenchmarkSourceFiles } = await import('./apikey.mjs');
  const files = [...apiKeyBenchmarkSourceFiles, 'tools/benchmark/apikey-calibration.mjs'];
  const hashes = async () =>
    Object.fromEntries(
      await Promise.all(
        files.map(async (file) => [
          file,
          createHash('sha256')
            .update(await readFile(resolve(root, file)))
            .digest('hex'),
        ]),
      ),
    );
  const sourceFilesSha256 = await hashes(),
    sourceCommit = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: root,
      encoding: 'utf8',
    }).trim(),
    workingTreeDirty =
      execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
        .length > 0;
  await writeFile(
    resolve(output, 'plan.json'),
    JSON.stringify(
      {
        rates: plan.rates,
        sourceCommit,
        workingTreeDirty,
        sourceFilesSha256,
        declaredBeforeExecution: true,
        samplesPerProfile: 50,
        warmupsPerProfile: 5,
        concurrency: 1,
        releaseGate: false,
      },
      null,
      2,
    ) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
  const result = await collectApiKeyCalibrationCandidates(plan.rates, async (rate) =>
    runApiKeyBenchmark(['--calibration-rate', String(rate), resolve(output, 'rate-' + rate)]),
  );
  assert.deepEqual(
    await hashes(),
    sourceFilesSha256,
    'Calibration sources changed during execution',
  );
  const report = {
    scenarioId: 'apikey-declared-rate-calibration',
    status:
      result.completed && result.selectedCommonRate !== null
        ? 'CALIBRATION_OBSERVATIONS'
        : 'FAILED_CALIBRATION',
    ...result,
    declaredRates: plan.rates,
    sourceCommit,
    workingTreeDirty,
    sourceFilesSha256,
    nodeVersion: process.version,
    concurrency: 1,
    samplesPerProfile: 50,
    warmupsPerProfile: 5,
    classification: 'FUNCTIONAL_PROBE',
    measured: false,
    timed: result.candidates.some(
      (candidate) => candidate.qualified || candidate.completedOperations > 0,
    ),
    repetitions: 1,
    confidenceInterval95: null,
    releaseGate: false,
    historicalOriginal25RateResultsReclassified: false,
    candidateProcessScope:
      'Shared coordinator/module cache; each candidate owns a fresh fixture and four fresh verifier workers',
    crossRuntimeSelection:
      'Use the intersection of actually qualified declared rates, without assuming monotonic capacity',
    limitations:
      'Finite candidate acceptance only; no maximum-capacity, equivalent-policy overhead, five repetitions or hour-soak acceptance. Original25/s smoke and its retained failures remain separate.',
  };
  await writeFile(resolve(output, 'report.json'), JSON.stringify(report, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx',
  });
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const report = await runApiKeyCalibration(process.argv.slice(2));
    console.log(
      JSON.stringify({
        status: report.status,
        selectedCommonRate: report.selectedCommonRate,
        releaseGate: false,
      }),
    );
    if (report.status !== 'CALIBRATION_OBSERVATIONS') process.exitCode = 1;
  } catch {
    console.error('API-key calibration failed; retain the private candidate observations');
    process.exitCode = 1;
  }
}
