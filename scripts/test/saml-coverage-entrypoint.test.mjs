// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, copyFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';

test('SAML coverage executes nested authored suites and refuses missing builds, stale tests and uncovered code', () => {
  const root = mkdtempSync(join(tmpdir(), 'arkenivajs-saml-coverage-selection-')),
    trace = join(root, 'executed.jsonl'),
    implementation = join(root, 'packages/security-saml/dist/selection.js'),
    suites = ['first.unit.test', 'nested/second.unit.test'];
  try {
    mkdirSync(dirname(implementation), { recursive: true });
    mkdirSync(join(root, 'scripts'), { recursive: true });
    writeFileSync(join(root, 'package.json'), '{"type":"module"}\n');
    const completeImplementation = 'export const selected = 7;\n';
    writeFileSync(implementation, completeImplementation);
    for (const script of ['test-saml-coverage.mjs', 'test-reports.mjs'])
      copyFileSync(new URL('../' + script, import.meta.url), join(root, 'scripts', script));
    for (const suite of suites) {
      const authored = join(root, 'packages/security-saml/test/unit', suite + '.ts'),
        compiled = join(root, 'packages/security-saml/dist-test/unit', suite + '.js');
      mkdirSync(dirname(authored), { recursive: true });
      mkdirSync(dirname(compiled), { recursive: true });
      writeFileSync(authored, '// Owned test-selection fixture\n');
      writeFileSync(
        compiled,
        `import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync } from 'node:fs';
import { selected } from ${JSON.stringify(pathToFileURL(implementation).href)};
test('Owned SAML coverage selection', () => {
  assert.equal(selected, 7);
  appendFileSync(${JSON.stringify(trace)}, ${JSON.stringify(JSON.stringify(suite) + '\n')});
});
`,
      );
    }
    const environment = { ...process.env };
    delete environment.NODE_TEST_CONTEXT;
    delete environment.ARKENIVA_TEST_REPORT_DIRECTORY;
    const run = () =>
      spawnSync(process.execPath, [join(root, 'scripts/test-saml-coverage.mjs')], {
        cwd: root,
        env: environment,
        encoding: 'utf8',
        timeout: 20000,
      });
    const accepted = run();
    assert.ifError(accepted.error);
    assert.equal(accepted.status, 0, accepted.stdout + accepted.stderr);
    assert.deepEqual(
      readFileSync(trace, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line))
        .sort(),
      [...suites].sort(),
    );
    const missing = join(root, 'packages/security-saml/dist-test/unit/nested/second.unit.test.js'),
      bytes = readFileSync(missing);
    rmSync(missing);
    const missingBuild = run();
    assert.ifError(missingBuild.error);
    assert.notEqual(missingBuild.status, 0, 'Missing compiled security tests must refuse coverage');
    writeFileSync(missing, bytes);
    const stale = join(root, 'packages/security-saml/dist-test/unit/stale.unit.test.js');
    writeFileSync(stale, 'throw new Error("An obsolete compiled suite must not execute");\n');
    const staleBuild = run();
    assert.ifError(staleBuild.error);
    assert.notEqual(staleBuild.status, 0, 'Stale compiled security tests must refuse coverage');
    rmSync(stale);
    writeFileSync(
      implementation,
      completeImplementation + 'export function untested() {\n  return 42;\n}\n',
    );
    const uncovered = run();
    assert.ifError(uncovered.error);
    assert.notEqual(uncovered.status, 0, 'Uncovered security code must fail the enforced target');
    assert.match(uncovered.stdout + uncovered.stderr, /coverage/);
    writeFileSync(implementation, completeImplementation);
    const restored = run();
    assert.ifError(restored.error);
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
