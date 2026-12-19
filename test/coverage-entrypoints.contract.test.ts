// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';

const cases: readonly {
  name: string;
  command: string;
  script: string;
  package: string;
  environment: NodeJS.ProcessEnv;
  files: readonly string[];
  optional: readonly string[];
}[] = [
  {
    name: 'Kafka',
    command: 'coverage:kafka',
    script: 'test-kafka-coverage.mjs',
    package: 'messaging-kafka',
    environment: {
      ARKENIVA_KAFKA_DISPOSABLE: '1',
      ARKENIVA_KAFKA_CONTROL: '1',
      ARKENIVA_KAFKA_SECRETS: 'fixture',
    },
    files: [
      'packages/messaging-kafka/dist-test/unit/discovered.unit.test.js',
      'packages/messaging-kafka/dist-test/integration/discovered.integration.test.js',
      'examples/kafka/dist-test/kafka.test.js',
      'examples/kafka/dist-test/kafka.integration.js',
      'scripts/test/kafka-boundaries.integration.mjs',
    ],
    optional: [],
  },
  {
    name: 'XML',
    command: 'coverage:xml',
    script: 'test-xml-coverage.mjs',
    package: 'data-xml',
    environment: { ARKENIVA_XML_NS_ACTIVE: '1' },
    files: [
      'packages/data-xml/dist-test/unit/discovered.unit.test.js',
      'packages/data-xml/dist-test/contract/discovered.contract.test.js',
      'packages/data-xml/dist-test/property/discovered.property.test.js',
      'packages/data-xml/dist-test/integration/discovered.integration.test.js',
      'examples/xml/dist-test/discovered.test.js',
      'examples/xml/dist-test/discovered.integration.js',
    ],
    optional: [
      'packages/data-xml/dist-test/contract/discovered.contract.test.js',
      'packages/data-xml/dist-test/property/discovered.property.test.js',
    ],
  },
  {
    name: 'WebAuthn',
    command: 'coverage:webauthn',
    script: 'test-webauthn-coverage.mjs',
    package: 'security-webauthn',
    environment: {
      ARKENIVA_POSTGRES_DISPOSABLE: '1',
      DATABASE_URL: 'owned-selection-test',
      ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE: '1',
      ARKENIVA_WEBAUTHN_BROWSER_URL: 'http://127.0.0.1:19222',
    },
    files: [
      'packages/security-webauthn/dist-test/unit/discovered.unit.test.js',
      'examples/postgres/dist-test/integration/webauthn-state.integration.test.js',
      'examples/postgres/dist-test/integration/webauthn-algorithms.integration.test.js',
      'examples/postgres/dist-test/browser/webauthn.browser.test.js',
    ],
    optional: [],
  },
];

for (const fixture of cases)
  test(fixture.name + ' coverage executes every required suite and fails on missing inputs', () => {
    const root = mkdtempSync(join(tmpdir(), 'arkenivajs-coverage-selection-')),
      trace = join(root, 'executed.jsonl'),
      source = join(root, 'packages', fixture.package, 'dist', 'selection.js'),
      manifest = JSON.parse(readFileSync('package.json', 'utf8'));
    assert.equal(manifest.scripts[fixture.command], 'node scripts/' + fixture.script);
    try {
      mkdirSync(dirname(source), { recursive: true });
      mkdirSync(join(root, 'scripts'), { recursive: true });
      writeFileSync(join(root, 'package.json'), '{"type":"module"}\n');
      writeFileSync(source, 'export const selected = 7;\n');
      for (const script of [fixture.script, 'test-reports.mjs'])
        copyFileSync(join('scripts', script), join(root, 'scripts', script));
      for (const file of fixture.files) {
        const path = join(root, file);
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(
          path,
          `import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync } from 'node:fs';
import { selected } from ${JSON.stringify(pathToFileURL(source).href)};
test('Owned coverage selection', () => {
  assert.equal(selected, 7);
  appendFileSync(${JSON.stringify(trace)}, ${JSON.stringify(JSON.stringify(file) + '\n')});
});
`,
        );
      }
      const environment: NodeJS.ProcessEnv = { ...process.env, ...fixture.environment };
      delete environment.NODE_TEST_CONTEXT;
      delete environment.ARKENIVA_TEST_REPORT_DIRECTORY;
      const run = () =>
        spawnSync(process.execPath, [join(root, 'scripts', fixture.script)], {
          cwd: root,
          env: environment,
          encoding: 'utf8',
          timeout: 20000,
        });
      const accepted = run();
      assert.ifError(accepted.error);
      assert.equal(accepted.status, 0, accepted.stdout + accepted.stderr);
      const executed = readFileSync(trace, 'utf8')
        .trim()
        .split('\n')
        .map((line: string) => JSON.parse(line) as string);
      assert.deepEqual(executed.sort(), [...fixture.files].sort());
      if (fixture.optional.length) {
        for (const file of fixture.optional) rmSync(join(root, file));
        const available = run();
        assert.ifError(available.error);
        assert.equal(available.status, 0, 'Unimplemented optional suites must not be required');
      }
      for (const file of fixture.files.filter((file) => !fixture.optional.includes(file))) {
        const path = join(root, file),
          contents = readFileSync(path);
        rmSync(path);
        try {
          const rejected = run();
          assert.ifError(rejected.error);
          assert.notEqual(rejected.status, 0, 'Missing mandatory input must remain fatal: ' + file);
        } finally {
          writeFileSync(path, contents);
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
