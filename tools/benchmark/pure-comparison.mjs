// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { fork, execFileSync } from 'node:child_process';
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';
import { createHash } from 'node:crypto';
import { captureFile } from '../../scripts/file-capture.mjs';
import { runOrder } from './http-analysis.mjs';
import { createPureCollector } from './pure-collector.mjs';

/** Capture only the coordinator's visible limits, never its full environment or process status. */
async function runnerLimits() {
  const optional = async (path) => {
    if (process.platform !== 'linux') return null;
    try {
      return (await readFile(path, 'utf8')).trim() || null;
    } catch (error) {
      if (['ENOENT', 'EACCES', 'EPERM', 'ENOTDIR'].includes(error.code)) return null;
      throw error;
    }
  };
  const status = await optional('/proc/self/status');
  return {
    totalMemoryBytes: totalmem(),
    coordinatorCpuAffinity: status?.match(/^Cpus_allowed_list:[ \t]*(.+)$/m)?.[1] ?? null,
    cpu0Governor: await optional('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'),
    cgroupCpuMax: await optional('/sys/fs/cgroup/cpu.max'),
    cgroupMemoryMax: await optional('/sys/fs/cgroup/memory.max'),
  };
}

export async function runPureComparison(definition, args = process.argv.slice(2)) {
  assert.ok(
    definition && typeof definition === 'object' && !types.isProxy(definition),
    'The comparison definition must be trusted data',
  );
  const completion = Object.getOwnPropertyDescriptor(definition, 'verifyCompletion');
  assert.ok(
    !completion ||
      ('value' in completion &&
        (completion.value === undefined || typeof completion.value === 'function')),
    'Comparison completion verification must be a captured function',
  );
  const verifyCompletion = completion?.value;
  const coordinatorOption = Object.getOwnPropertyDescriptor(
    definition,
    'observeCoordinatorResources',
  );
  assert.ok(
    !coordinatorOption ||
      ('value' in coordinatorOption &&
        (coordinatorOption.value === undefined || typeof coordinatorOption.value === 'boolean')),
    'Coordinator resource observation must be a captured boolean',
  );
  const observeCoordinator =
    coordinatorOption?.value === true
      ? (await import('./coordinator-resources.mjs')).observeCoordinatorResources
      : undefined;
  const sustainedSelection = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
  let sustainedPlan;
  if (sustainedSelection) {
    const operations = Object.getOwnPropertyDescriptor(definition, 'sustainedOperations');
    assert.ok(
      operations && 'value' in operations,
      'This comparison has no declared sustained operations',
    );
    const { pureSustainedPlan } = await import('./pure-sustained-policy.mjs');
    sustainedPlan = pureSustainedPlan(args, operations.value);
  } else
    assert.ok(
      args.length === 2 && ['--verify', '--smoke'].includes(args[0]),
      'Use a declared comparison mode with a fresh absolute external report directory',
    );
  const declaredTrust = Object.getOwnPropertyDescriptor(definition, 'trustAnchorFile');
  assert.ok(
    !declaredTrust || 'value' in declaredTrust,
    'The comparison trust anchor must be captured data',
  );
  const trustAnchorFile = declaredTrust?.value;
  assert.ok(
    trustAnchorFile === undefined || typeof trustAnchorFile === 'string',
    'The comparison trust anchor must be an explicit file path',
  );
  const declaredSupervision = Object.getOwnPropertyDescriptor(definition, 'superviseProcessTree');
  assert.ok(
    !declaredSupervision || 'value' in declaredSupervision,
    'Process-tree supervision must be a captured boolean',
  );
  const superviseProcessTree = declaredSupervision?.value;
  assert.ok(
    superviseProcessTree === undefined || typeof superviseProcessTree === 'boolean',
    'Process-tree supervision must be a captured boolean',
  );
  const declaredTimeout = Object.getOwnPropertyDescriptor(definition, 'profileTimeoutMs');
  assert.ok(
    !declaredTimeout || 'value' in declaredTimeout,
    'The supervised profile budget must be a captured integer',
  );
  const declaredProfile = Object.getOwnPropertyDescriptor(definition, 'resourceProfile');
  assert.ok(!declaredProfile || 'value' in declaredProfile);
  const resourceProfile = declaredProfile?.value ?? 'standard';
  assert.ok(['standard', 'sustained'].includes(resourceProfile));
  assert.ok(resourceProfile !== 'sustained' || superviseProcessTree === true);
  assert.ok(
    !sustainedPlan || superviseProcessTree !== true || resourceProfile === 'sustained',
    'Checked windows require an explicit sustained supervision profile',
  );
  const maximumTimeoutMs = resourceProfile === 'sustained' ? 300000 : 120000;
  const configuredTimeout = declaredTimeout?.value;
  assert.ok(
    configuredTimeout === undefined ||
      (Number.isSafeInteger(configuredTimeout) &&
        configuredTimeout >= 30000 &&
        configuredTimeout <= maximumTimeoutMs),
    'The supervised profile budget is outside the selected finite resource profile',
  );
  assert.ok(
    configuredTimeout === undefined || superviseProcessTree === true,
    'A custom profile budget requires explicit process-tree supervision',
  );
  const profileTimeoutMs = configuredTimeout === undefined ? 30000 : configuredTimeout;
  assert.ok(
    !sustainedPlan?.measured || superviseProcessTree !== true || profileTimeoutMs === 300000,
    'Checked windows require the full supervised duration budget',
  );
  const supervisedMeasurement =
    superviseProcessTree === true && (args[0] === '--smoke' || Boolean(sustainedPlan));
  assert.ok(
    !supervisedMeasurement || trustAnchorFile === undefined || Boolean(sustainedPlan),
    'Supervised comparison does not support trustAnchorFile',
  );
  const supervise = supervisedMeasurement
    ? (await import('./supervised-resources.mjs')).runSupervisedWorker
    : undefined;
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
    requested = resolve(sustainedPlan?.output ?? args[1]);
  assert.equal(
    requested,
    sustainedPlan?.output ?? args[1],
    'The evidence directory must be absolute and normalized',
  );
  const parent = await realpath(dirname(requested)),
    directory = resolve(parent, basename(requested));
  assert.ok(
    directory !== root && !directory.startsWith(root + sep),
    'Evidence must remain outside the source repository',
  );
  await mkdir(directory, { mode: 0o700 });
  const fixture = definition.fixture,
    privacyValues = definition.privacyValues;
  assert.ok(privacyValues.every((value) => typeof value === 'string' && value.length > 0));
  const orderSeed = 137,
    modeOrder = runOrder(1, orderSeed).map(({ mode }) => mode),
    limits = args[0] === '--verify' ? undefined : await runnerLimits();
  const records = [],
    coordinatorProfiles = [];
  let active, coordinatorObserver, coordinatorProfile;
  const { server: collector, snapshot: collectorSnapshot } = createPureCollector(privacyValues);
  await new Promise((done, reject) => {
    collector.once('error', reject);
    collector.listen(0, '127.0.0.1', done);
  });
  const endpoint = 'http://127.0.0.1:' + collector.address().port;
  try {
    const startedAt = new Date().toISOString();
    for (const mode of modeOrder) {
      let profileDirectory;
      if (sustainedPlan) {
        profileDirectory = resolve(directory, mode.toLowerCase());
        await mkdir(profileDirectory, { mode: 0o700 });
      }
      let result;
      if (observeCoordinator) {
        coordinatorProfile = { mode };
        coordinatorProfiles.push(coordinatorProfile);
        coordinatorObserver = observeCoordinator();
      }
      if (supervise) {
        const saveLifecycle = async (resource, workerReportedOk) => {
          if (!sustainedPlan) return;
          const lifecycle =
            JSON.stringify(
              {
                resource,
                workerReportedOk,
                validation: 'UNVERIFIED',
                releaseGate: false,
              },
              null,
              2,
            ) + '\n';
          for (const value of privacyValues) assert.equal(lifecycle.includes(value), false);
          await writeFile(resolve(profileDirectory, 'lifecycle-observations.json'), lifecycle, {
            mode: 0o600,
            flag: 'wx',
          });
        };
        let observed;
        try {
          observed = await supervise(
            definition.worker,
            {
              mode,
              fixture,
              measure: true,
              endpoint,
              ...(sustainedPlan
                ? { sustained: { ...sustainedPlan, directory: profileDirectory } }
                : {}),
            },
            {
              timeoutMs: profileTimeoutMs,
              profile: resourceProfile,
              ...(trustAnchorFile === undefined ? {} : { trustAnchorFile }),
              ...(resourceProfile === 'sustained' ? { sampleIntervalMs: 50 } : {}),
            },
          );
        } catch (error) {
          const captured =
            error && typeof error === 'object'
              ? Object.getOwnPropertyDescriptor(error, 'resource')
              : undefined;
          if (captured && 'value' in captured) await saveLifecycle(captured.value, false);
          throw error;
        }
        const { message, resource } = observed;
        await saveLifecycle(resource, message?.ok === true);
        assert.equal(message?.ok, true, 'The supervised comparison workload failed');
        assert.equal(resource.scope, 'whole-supervised-lifecycle');
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(resource.pythonObserverIncluded, false);
        assert.equal(resource.externalServerResourcesIncluded, false);
        assert.equal(
          resource.descendantDiscoveryQuality.inaccessibleReads,
          0,
          'Supervised discovery coverage is incomplete',
        );
        assert.equal(
          resource.descendantDiscoveryQuality.traversalLimitExceeded,
          false,
          'Supervised discovery coverage is incomplete',
        );
        assert.equal(
          resource.rssReadQuality.inaccessibleReads,
          0,
          'Supervised RSS coverage is incomplete',
        );
        assert.equal(
          resource.rssReadQuality.allObservedReadsAccessible,
          true,
          'Supervised RSS coverage is incomplete',
        );
        for (const name of [
          'elapsedMs',
          'userCpuSeconds',
          'systemCpuSeconds',
          'largestSingleProcessRssBytes',
          'sampledSummedRssPeakBytes',
          'sampledLargestSingleRssBytes',
          'maxSamplingGapMs',
        ])
          assert.ok(
            Number.isFinite(resource[name]) && resource[name] >= 0,
            'Supervised resource observations are invalid',
          );
        result = { ...message.result, processTreeResource: resource };
      } else
        result = await new Promise((done, reject) => {
          const child = fork(definition.worker, [], {
            execPath: process.execPath,
            execArgv: ['--max-old-space-size=256'],
            env: {
              NODE_ENV: 'test',
              LANG: 'C.UTF-8',
              TZ: 'UTC',
              ...(trustAnchorFile ? { NODE_EXTRA_CA_CERTS: trustAnchorFile } : {}),
            },
            stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
          });
          active = child;
          let message, failure;
          const timer = setTimeout(
            () => {
              failure = new Error('The isolated pure-helper workload exceeded its deadline');
              child.kill('SIGKILL');
            },
            sustainedPlan?.measured ? 300000 : 30000,
          );
          child.once('message', (value) => {
            message = value;
          });
          child.once('error', () => {
            failure = new Error('The isolated pure-helper workload could not start');
          });
          child.once('close', (code) => {
            clearTimeout(timer);
            active = undefined;
            if (failure || code !== 0 || message?.ok !== true)
              reject(failure ?? new Error('The isolated pure-helper workload failed'));
            else done(message.result);
          });
          child.send({
            mode,
            fixture,
            measure: args[0] === '--smoke' || Boolean(sustainedPlan),
            endpoint,
            ...(sustainedPlan
              ? { sustained: { ...sustainedPlan, directory: profileDirectory } }
              : {}),
          });
        });
      if (coordinatorObserver) {
        const observer = coordinatorObserver;
        coordinatorObserver = undefined;
        coordinatorProfile.resource = await observer.finishAsync();
        result = { ...result, coordinatorResource: coordinatorProfile.resource };
      }
      assert.equal(result.mode, mode);
      if (sustainedPlan) {
        assert.equal(result.measured, sustainedPlan.measured);
        assert.equal(result.records.length, 1);
        assert.deepEqual(result.sustained, {
          operation: sustainedPlan.operation,
          rate: sustainedPlan.rate,
          batchSize: sustainedPlan.batchSize,
          warmupSeconds: sustainedPlan.warmupSeconds,
          steadySeconds: sustainedPlan.steadySeconds,
          standardSamplingRatio: result.sustained.standardSamplingRatio,
        });
        assert.ok([0.1, 1].includes(result.sustained.standardSamplingRatio));
      }

      if (resourceProfile === 'sustained' || result.accepted === false) {
        const encoded =
          JSON.stringify(
            {
              ...result,
              validation: 'UNVERIFIED',
              releaseGate: false,
            },
            null,
            2,
          ) + '\n';
        for (const value of privacyValues) assert.equal(encoded.includes(value), false);
        await writeFile(resolve(directory, mode.toLowerCase() + '-observations.json'), encoded, {
          mode: 0o600,
          flag: 'wx',
        });
        if (result.accepted === false)
          assert.fail('The sustained comparison retained an unqualified load window');
      }
      records.push({
        ...result,
        classification: sustainedPlan?.measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
        measured: sustainedPlan?.measured ?? false,
        timed:
          (args[0] === '--smoke' || Boolean(sustainedPlan)) &&
          result.records.some((record) => record.sampleCount > 0),
      });
      coordinatorProfile = undefined;
    }
    assert.equal(
      collectorSnapshot().rejectedExports,
      0,
      'The comparison collector rejected an export',
    );
    if (verifyCompletion) {
      const accepted = await verifyCompletion(Object.freeze([...records]));
      assert.ok(
        accepted === undefined || accepted === true,
        'A comparison completion check rejected the observed work',
      );
    }
    const sourceFilesSha256 = {};
    const sourceDigest = async (name) => {
      const captured = await captureFile(
        new URL(name, import.meta.url),
        1048576,
        'Unsafe benchmark comparison source',
      );
      try {
        return createHash('sha256').update(captured.bytes).digest('hex');
      } finally {
        captured.bytes.fill(0);
      }
    };
    sourceFilesSha256['tools/benchmark/pure-comparison.mjs'] =
      await sourceDigest('pure-comparison.mjs');
    sourceFilesSha256['tools/benchmark/pure-collector.mjs'] =
      await sourceDigest('pure-collector.mjs');
    if (observeCoordinator)
      for (const name of ['coordinator-resources.mjs', 'gc-observer.mjs'])
        sourceFilesSha256['tools/benchmark/' + name] = await sourceDigest(name);
    // Only workers actually using the shared measured collector declare these source inputs.
    for (const row of records)
      for (const [name, digest] of Object.entries(row.resourceSourceFilesSha256 ?? {})) {
        assert.ok(
          [
            'tools/benchmark/pure-worker.mjs',
            'tools/benchmark/pure-worker-failure.mjs',
            'tools/benchmark/gc-observer.mjs',
            'tools/benchmark/http-analysis.mjs',
            'tools/benchmark/pure-sustained.mjs',
            'tools/benchmark/pure-sustained-policy.mjs',
            'tools/benchmark/mfa-resources.mjs',
            'tools/benchmark/csrf-policy.mjs',
            'tools/benchmark/mfa-privacy.mjs',
          ].includes(name),
        );
        assert.match(digest, /^[a-f0-9]{64}$/);
        assert.equal(
          digest,
          await sourceDigest(name.slice('tools/benchmark/'.length)),
          'Benchmark resource source changed during the comparison',
        );
        sourceFilesSha256[name] = digest;
      }
    const report = {
      scenarioId: definition.scenarioId,
      gitSha: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(),
      workingTreeDirty:
        execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim()
          .length > 0,
      sourceFilesSha256,
      nodeVersion: process.version,
      ...(limits ? { startedAt, orderSeed, modeOrder } : {}),
      classification: sustainedPlan?.measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
      measured: sustainedPlan?.measured ?? false,
      timed: records.some((record) => record.timed),
      releaseGate: false,
      repetitions: 1,
      hardware: {
        cpuModel: cpus()[0]?.model ?? null,
        logicalCpus: cpus().length,
        platform: platform(),
        kernel: release(),
        architecture: arch(),
        ...limits,
      },
      inputs: sustainedPlan
        ? {
            ...definition.inputs,
            timingEngine: 'monotonic-fixed-offer-batches',
            tinybenchUsed: false,
          }
        : definition.inputs,
      ...(sustainedPlan
        ? {
            sustained: {
              operation: sustainedPlan.operation,
              rate: sustainedPlan.rate,
              batchSize: sustainedPlan.batchSize,
              warmupSeconds: sustainedPlan.warmupSeconds,
              steadySeconds: sustainedPlan.steadySeconds,
              workerTimeoutMs: sustainedPlan.measured ? 300000 : 30000,
              individualOperationTailLatencyObserved: false,
              samplingRatioStandard: records.find((row) => row.mode === 'STANDARD').sustained
                .standardSamplingRatio,
              samplingRatioDetailed: 1,
            },
          }
        : {}),
      observationCoverage: definition.observationCoverage,
      resourceCoverage:
        'Whole child process during measurement, including warmup and measurement-tool import; memory uses interval sampling and endpoints. Shared-worker CPU, memory, ELU and end time are frozen before bounded GC delivery draining; gcDelivery describes wholly in-window entries and excluded boundaries. Other workers retain their declared resource coverage. Short runs may have no GC or event-loop samples.',
      ...(observeCoordinator
        ? {
            coordinatorResourceCoverage:
              'Separate coordinator-process aggregate from observer creation before each worker launch through physical worker retirement and supervised lifecycle checkpointing. Includes collector, coordinator-hosted fixture work and observer overhead; excludes child processes, Python supervisor, external servers, comparison completion checks and final report writing. CPU seconds, interval-sampled RSS/heap bytes, ELU, delay and in-window GC are not per-operation or per-tenant costs. Resource boundaries freeze before bounded GC draining; unsampled delay is null. Do not combine RSS scopes or treat these lifecycle windows as worker measurement windows.',
          }
        : {}),
      ...(supervisedMeasurement
        ? {
            ...(configuredTimeout === undefined ? {} : { profileTimeoutMs }),
            ...(resourceProfile === 'sustained' ? { resourceProfile } : {}),
            processTreeResourceCoverage:
              'Separate whole-supervised-lifecycle user/system CPU in seconds includes Node bridge/worker/native descendants, startup, verification, warmup, measurement, export and cleanup. RSS bytes distinguish sampled non-atomic process sums from largest single-process RSS; shared pages may repeat and brief peaks may be missed. Python observer, parent/collector and external servers are excluded. Inaccessible or truncated discovery/RSS observations are refused; vanished short-lived observations remain explicit. Existing measured-window worker resources retain their original meaning.',
          }
        : {}),
      limitations:
        definition.limitations ??
        'Local microcomparison with timer overhead; no entropy guarantee, distributed ordering guarantee, confidence interval, release budget, five repetitions or soak claim.',
      collector: {
        receivedBodies: collectorSnapshot().receivedBodies,
        totalBytes: collectorSnapshot().totalBytes,
        [definition.privacyField]: 0,
      },
      records,
    };
    const encoded = JSON.stringify(report, null, 2) + '\n';
    for (const value of privacyValues) assert.equal(encoded.includes(value), false);
    // The final JSON marks completion only after all qualified batch samples have been written.
    if (sustainedPlan) {
      const { pureBatchCsv } = await import('./pure-sustained-policy.mjs');
      const csv = pureBatchCsv(sustainedPlan, records);
      for (const value of privacyValues) assert.equal(csv.includes(value), false);
      await writeFile(resolve(directory, 'batches.csv'), csv, { mode: 0o600, flag: 'wx' });
    }
    await writeFile(resolve(directory, 'report.json'), encoded, { mode: 0o600, flag: 'wx' });
    console.log(
      JSON.stringify({
        status: 'PASS',
        classification: report.classification,
        measured: report.measured,
        timed: report.timed,
        releaseGate: false,
        profiles: records.length,
        report: resolve(directory, 'report.json'),
      }),
    );
    return report;
  } catch (error) {
    let primary = error;
    if (coordinatorObserver) {
      const observer = coordinatorObserver;
      try {
        coordinatorProfile.resource = await observer.finishAsync();
      } catch (resourceError) {
        primary = new AggregateError(
          [error, resourceError],
          'The comparison and its coordinator resource observation failed',
          { cause: error },
        );
      }
    }
    try {
      await writeFile(
        resolve(directory, 'collector-rejection-observations.json'),
        JSON.stringify(
          {
            collector: collectorSnapshot(),
            ...(observeCoordinator
              ? {
                  coordinatorProfiles: coordinatorProfiles.map(({ mode, resource }) => ({
                    mode,
                    resource: resource ?? null,
                  })),
                }
              : {}),
            validation: 'UNVERIFIED',
            releaseGate: false,
          },
          null,
          2,
        ) + '\n',
        { mode: 0o600, flag: 'wx' },
      );
    } catch (checkpointError) {
      throw new AggregateError(
        [primary, checkpointError],
        'The comparison and its collector checkpoint failed',
        { cause: checkpointError },
      );
    }
    throw primary;
  } finally {
    if (active) {
      const child = active;
      await new Promise((done) => {
        child.once('close', done);
        child.kill('SIGKILL');
      });
    }
    collector.closeAllConnections();
    await new Promise((done) => collector.close(done));
  }
}
