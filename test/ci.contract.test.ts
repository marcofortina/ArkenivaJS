// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join, delimiter } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';
test('Kafka integration uses actual pinned KRaft, TLS/SASL, native ABI builds and independent public consumers on every Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['kafka-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  assert.equal(job.env.ARKENIVA_KAFKA_DISPOSABLE, '1');
  assert.equal(job.env.ARKENIVA_KAFKA_CONTROL, '1');
  assert.equal(job.env.MAKEFLAGS, '-j2');
  assert.equal(job.env.npm_config_jobs, '2');
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm coverage:kafka',
    'pnpm --filter @arkenivajs/example-kafka test:integration',
    'pnpm test:packed:examples --integration kafka',
  ])
    assert.ok(commands.includes(command));
  const buildIndex = job.steps.findIndex((step: { run?: string }) =>
    step.run?.includes('pnpm rebuild @confluentinc/kafka-javascript'),
  );
  const reportsIndex = job.steps.findIndex((step: { run?: string }) =>
    step.run?.includes('ARKENIVA_TEST_REPORT_DIRECTORY=%s/kafka-reports'),
  );
  assert.ok(reportsIndex >= 0 && buildIndex > reportsIndex);
  const build = job.steps[buildIndex].run;
  const directory = mkdtempSync(join(tmpdir(), 'arkenivajs-native-build-contract-'));
  try {
    const executable = join(directory, 'pnpm'),
      log = join(directory, 'native-build.log'),
      trace = join(directory, 'commands.log'),
      proof = join(directory, 'native-zlib-isolation.json');
    writeFileSync(
      executable,
      `#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = test:dependency-patches ]; then
  stage=dependency-patches
elif [ "$#" = 2 ] && [ "$1" = rebuild ] && [ "$2" = @confluentinc/kafka-javascript ]; then
  stage=native-build
else
  exit 93
fi
printf '%s\\n' "$stage" >> "$ARKENIVA_TEST_COMMAND_TRACE"
[ "$stage" != "$ARKENIVA_TEST_FAIL_STAGE" ] || exit 31
if [ "$stage" = native-build ]; then
  printf 'Owned native build diagnostic\\n'
  exit "$ARKENIVA_TEST_BUILD_EXIT"
fi
`,
      { mode: 0o700 },
    );
    writeFileSync(
      join(directory, 'python3'),
      `#!/bin/sh
if [ "$#" = 8 ] && [ "$1" = -B ] && [ "$2" = -m ] && [ "$3" = unittest ] && [ "$4" = discover ] && [ "$5" = -s ] && [ "$6" = tools/ci ] && [ "$7" = -p ]; then
  case "$8" in
    test_seed_kafka_source.py) stage=seed-tests ;;
    test_verify_kafka_native.py) stage=isolation-tests ;;
    *) exit 94 ;;
  esac
elif [ "$#" = 4 ] && [ "$1" = -B ] && [ "$2" = tools/ci/seed_kafka_source.py ] && [ "$3" = "$GITHUB_WORKSPACE" ] && [ "$4" = "$ARKENIVA_TEST_REPORT_DIRECTORY" ]; then
  stage=seed
elif [ "$#" = 3 ] && [ "$1" = -B ] && [ "$2" = tools/ci/verify_kafka_native.py ] && [ "$3" = packages/messaging-kafka/node_modules/@confluentinc/kafka-javascript/build/Release/confluent-kafka-javascript.node ]; then
  stage=isolation-proof
else
  exit 94
fi
printf '%s\\n' "$stage" >> "$ARKENIVA_TEST_COMMAND_TRACE"
[ "$stage" != "$ARKENIVA_TEST_FAIL_STAGE" ] || exit 31
if [ "$stage" = isolation-proof ]; then
  printf '{"status":"PASS"}\\n'
fi
`,
      { mode: 0o700 },
    );
    const stages = [
      'dependency-patches',
      'seed-tests',
      'seed',
      'native-build',
      'isolation-tests',
      'isolation-proof',
    ];
    const cases = [
      { buildExit: 0, failStage: '', status: 0 },
      { buildExit: 7, failStage: '', status: 7 },
      ...stages
        .filter((stage) => stage !== 'native-build')
        .map((failStage) => ({ buildExit: 0, failStage, status: 31 })),
    ];
    for (const { buildExit, failStage, status } of cases) {
      writeFileSync(trace, '');
      rmSync(log, { force: true });
      rmSync(proof, { force: true });
      const result = spawnSync('bash', ['-c', build], {
        timeout: 5000,
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: directory + delimiter + (process.env.PATH ?? ''),
          GITHUB_WORKSPACE: join(directory, 'owned workspace'),
          ARKENIVA_TEST_REPORT_DIRECTORY: directory,
          ARKENIVA_TEST_BUILD_EXIT: String(buildExit),
          ARKENIVA_TEST_FAIL_STAGE: failStage,
          ARKENIVA_TEST_COMMAND_TRACE: trace,
        },
      });
      assert.ifError(result.error);
      assert.equal(
        result.status,
        status,
        'Native prerequisites, pipefail and isolation proof must preserve the failed command status',
      );
      const expected = failStage
        ? stages.slice(0, stages.indexOf(failStage) + 1)
        : buildExit
          ? stages.slice(0, stages.indexOf('native-build') + 1)
          : stages;
      assert.deepEqual(readFileSync(trace, 'utf8').trim().split('\n'), expected);
      if (expected.includes('native-build'))
        assert.equal(readFileSync(log, 'utf8'), 'Owned native build diagnostic\n');
      if (status === 0)
        assert.deepEqual(JSON.parse(readFileSync(proof, 'utf8')), { status: 'PASS' });
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  assert.ok(
    commands.some((command) =>
      command.includes(
        'apache/kafka@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f',
      ),
    ),
  );
  assert.ok(commands.some((command) => command.includes('arkenivajs.fixture.owner')));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
});
test('XML integration requires vetted native schema binaries and isolated real consumers on every supported Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['xml-integration'];
  assert.equal(job['runs-on'], 'ubuntu-24.04');
  assert.equal(job.env.ARKENIVA_XML_DISPOSABLE, '1');
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  assert.ok(commands.some((value) => value.includes('libxml2-utils=2.9.14+dfsg-1.3ubuntu3.10')));
  for (const command of [
    'python3 examples/xml/test/fixtures/run.py -- pnpm coverage:xml',
    "python3 -B -m unittest discover -s examples/xml/test/fixtures -p 'test_*.py'",
    'pnpm test:packed:examples --integration xml',
  ])
    assert.ok(commands.includes(command));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('AMQP integration requires an owned verified broker, restart and packed native consumers on every supported Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['amqp-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm --filter @arkenivajs/messaging-amqp test:integration',
    'pnpm --filter @arkenivajs/example-amqp test:integration',
    'pnpm test:packed:examples --integration amqp',
  ])
    assert.ok(commands.includes(command));
  assert.ok(commands.some((command) => command.includes('test/fixtures/prepare.py --github-env')));
  const teardown = job.steps.find((step: { run?: string }) =>
    step.run?.includes('control.py teardown'),
  );
  assert.equal(teardown?.if, "always() && env.ARKENIVA_AMQP_FIXTURE != ''");
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('Cache windows retain separate JSON evidence even when a Redis worker fails', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['redis-integration'],
    probe = job.steps.find((step: { id?: string }) => step.id === 'cache-window'),
    retained = job.steps[job.steps.indexOf(probe) + 1];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  assert.equal(
    probe.env.ARKENIVA_CACHE_WINDOW_TEST_DIRECTORY,
    '${{ runner.temp }}/cache-window-evidence',
  );
  assert.deepEqual(probe.run.trim().split('\n'), [
    'umask 077',
    'mkdir -m 700 "$ARKENIVA_CACHE_WINDOW_TEST_DIRECTORY"',
    'pnpm --filter @arkenivajs/benchmark-foundation test:integration:cache-sustained',
  ]);
  assert.equal(
    retained.if,
    "always() && (steps.cache-window.outcome == 'success' || steps.cache-window.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.deepEqual(retained.with, {
    name: 'cache-window-node-${{ matrix.node }}',
    path: '${{ runner.temp }}/cache-window-evidence/**/*.json',
    'retention-days': 14,
    'if-no-files-found': 'error',
  });
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('LDAP integration requires verified OpenLDAP and packed consumers on every supported Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['ldap-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm --filter @arkenivajs/security-ldap test:integration',
    'pnpm --filter @arkenivajs/example-ldap test:integration',
    'pnpm test:packed:examples --integration ldap',
  ])
    assert.ok(commands.includes(command));
  const window = job.steps.find((step: { id?: string }) => step.id === 'ldap-window');
  assert.equal(window.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE, '1');
  assert.equal(window.env.ARKENIVA_LDAP_WINDOW_TEST_RATE, '1');
  assert.equal(
    window.env.ARKENIVA_LDAP_WINDOW_TEST_DIRECTORY,
    '${{ runner.temp }}/ldap-window-evidence',
  );
  assert.ok(window.run.includes('umask 077'));
  assert.ok(window.run.includes('mkdir -m 700 "$ARKENIVA_LDAP_WINDOW_TEST_DIRECTORY"'));
  assert.ok(window.run.includes('test:integration:ldap-sustained'));
  const retained = job.steps.find((step: { with?: { name?: string } }) =>
    step.with?.name?.startsWith('ldap-window-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.ldap-window.outcome == 'success' || steps.ldap-window.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/ldap-window-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('SMTP integration verifies actual TLS, native recipient outcomes and packed consumers on each Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['mail-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm --filter @arkenivajs/mail test:integration',
    'pnpm --filter @arkenivajs/example-mail test',
    'pnpm test:packed:examples --example mail',
  ])
    assert.ok(commands.includes(command));
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('Webhook integration verifies raw signatures, TLS and packed consumers on each Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['webhooks-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm --filter @arkenivajs/webhooks test:integration',
    'pnpm --filter @arkenivajs/example-webhooks test',
    'pnpm test:packed:examples --example webhooks',
  ])
    assert.ok(commands.includes(command));
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('Multipart integration verifies native HTTP, HTTPS, HTTP2 and packed consumers on each Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['upload-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const command of [
    'pnpm --filter @arkenivajs/upload test:integration',
    'pnpm --filter @arkenivajs/example-upload test',
    'pnpm test:packed:examples --example upload',
  ])
    assert.ok(commands.includes(command));
  assert.ok(!JSON.stringify(job).includes('NODE_TLS_REJECT_UNAUTHORIZED'));
  assert.ok(!JSON.stringify(job).includes('continue-on-error'));
});
test('CI runs only on main pushes with immutable official Actions and read-only permissions', () => {
  const workflow = readFileSync('.github/workflows/ci.yml', 'utf8');
  const pins = [...workflow.matchAll(/uses: (actions\/[a-z-]+)@([a-f0-9]+)/g)];
  const uniqueActions = new Set(pins.map((pin) => pin[1]));
  assert.deepEqual([...uniqueActions].sort(), [
    'actions/checkout',
    'actions/setup-node',
    'actions/upload-artifact',
  ]);
  for (const name of uniqueActions) {
    assert.equal(new Set(pins.filter((pin) => pin[1] === name).map((pin) => pin[2])).size, 1);
  }
  for (const pin of pins) assert.equal(pin[2]?.length, 40);
  assert.ok(workflow.includes('contents: read'));
  assert.deepEqual(parse(workflow).on, { push: { branches: ['main'] } });
  assert.ok(!workflow.includes('continue-on-error'));
});

test('PostgreSQL compatibility covers both reviewed servers on every supported Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const job = workflow.jobs['postgres-integration'];
  assert.deepEqual(job.strategy.matrix, {
    node: ['22.23.4', '24.22.1', '26.12.1'],
    postgres: ['17', '18'],
  });
  assert.equal(job.strategy['fail-fast'], false);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  const guards = commands.indexOf(
    'python3 packages/database-postgres/test/fixtures/test_prepare.py',
  );
  const preparation = commands.findIndex((command) =>
    command.startsWith('python3 packages/database-postgres/test/fixtures/prepare.py '),
  );
  assert.ok(guards >= 0 && preparation > guards);
  assert.ok(commands[preparation]?.includes('--server-major "${{ matrix.postgres }}"'));
  for (const gate of [
    'pnpm coverage:postgres',
    'pnpm --filter @arkenivajs/benchmark-foundation test:integration',
    'python3 packages/security-oauth-client/test/fixtures/run.py --test-only -- pnpm --filter @arkenivajs/example-postgres test:integration',
    'python3 packages/security-oauth-client/test/fixtures/run.py --test-only -- pnpm test:packed:examples --integration postgres',
    'pnpm coverage:webauthn',
    'pnpm test:packed:examples --browser postgres',
  ])
    assert.ok(commands.includes(gate), 'Every PostgreSQL/Node pair must run ' + gate);
  const browser = job.steps.find((step: { run?: string }) => step.run === 'pnpm coverage:webauthn');
  assert.equal(browser.env.ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE, '1');
  const fixture = parse(
    readFileSync('examples/postgres/test/fixtures/browser/compose.yaml', 'utf8'),
  ).services.chromium;
  assert.match(
    fixture.image,
    /^mcr\.microsoft\.com\/playwright:v1\.64\.0-noble@sha256:[a-f0-9]{64}$/,
  );
  assert.equal(fixture.read_only, true);
  assert.equal(fixture.network_mode, 'host');
  assert.ok(fixture.command.includes('--remote-debugging-address=127.0.0.1'));
});

test('Optional standard APIs retain explicit Node/package coverage and cannot bypass public contract gates', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const job = workflow.jobs['standard-apis-unit'];
  assert.deepEqual(job.strategy.matrix, {
    node: ['22.23.4', '24.22.1', '26.12.1'],
    package: [
      'cli',
      'data-barcodes',
      'data-compression',
      'data-csv',
      'data-identifiers',
      'data-json',
      'data-time',
      'data-validation',
      'data-xml',
      'dns',
      'mail',
      'messaging-amqp',
      'messaging-kafka',
      'proxy',
      'realtime',
      'security-apikey',
      'security-crypto',
      'security-http',
      'security-ldap',
      'security-magiclink',
      'security-oauth-client',
      'security-mtls',
      'security-password',
      'security-saml',
      'security-scim',
      'security-sessions',
      'security-x509',
      'socket',
      'sftp',
      'soap',
      'grpc',
      'upload',
      'webhooks',
    ],
  });
  assert.equal(job.strategy['fail-fast'], false);
  assert.ok(job['timeout-minutes'] <= 10);
  const commands = (job.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  for (const gate of ['build', 'typecheck', 'lint', 'test'])
    assert.ok(
      commands.some((command) => command.includes('matrix.package') && command.includes(gate)),
    );
  assert.ok(commands.includes('pnpm install --frozen-lockfile --ignore-scripts'));
  const checks = (workflow.jobs.checks.steps as readonly { run?: string }[]).flatMap((step) =>
    step.run ? [step.run] : [],
  );
  assert.ok(checks.includes('pnpm verify'));
  assert.ok(checks.includes('pnpm --filter @arkenivajs/benchmark-foundation test'));
});

test('SAML checked windows select an explicit functional load and retain failed private evidence', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    window = job.steps.find((step: { id?: string }) => step.id === 'saml-window');
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(window.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE, '1');
  assert.equal(window.env.ARKENIVA_SAML_WINDOW_TEST_RATE, '1');
  assert.equal(
    window.env.ARKENIVA_SAML_WINDOW_TEST_DIRECTORY,
    '${{ runner.temp }}/saml-window-evidence',
  );
  assert.ok(window.run.includes('umask 077'));
  assert.ok(window.run.includes('mkdir -m 700 "$ARKENIVA_SAML_WINDOW_TEST_DIRECTORY"'));
  assert.ok(window.run.includes('test:integration:saml-sustained'));
  assert.ok(!JSON.stringify(window).includes('continue-on-error'));
  const retained = job.steps.find((step: { with?: { name?: string } }) =>
    step.with?.name?.startsWith('saml-window-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.saml-window.outcome == 'success' || steps.saml-window.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/saml-window-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Authenticated GraphQL, routing and Italian OIDC smoke gates retain evidence on every Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  const build = job.steps.findIndex((step: { run?: string }) => step.run === 'pnpm verify');
  assert.ok(build >= 0);
  for (const [component, environmentName, workloadKind] of [
    ['graphql', 'GRAPHQL', 'unit'],
    ['routing', 'ROUTING', 'unit'],
    ['italian-eid', 'EID', 'integration'],
  ]) {
    const index = job.steps.findIndex(
      (step: { id?: string }) => step.id === component + '-comparison',
    );
    assert.ok(index > build);
    const step = job.steps[index],
      prefix = 'ARKENIVA_' + environmentName;
    assert.equal(step.env[prefix + '_BENCHMARK_DISPOSABLE'], '1');
    assert.equal(
      step.env[prefix + '_SMOKE_TEST_DIRECTORY'],
      '${{ runner.temp }}/' + component + '-smoke-evidence',
    );
    assert.equal(step['continue-on-error'], undefined);
    assert.ok(step.run.includes('umask 077'));
    if (component === 'italian-eid')
      assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_EID_SMOKE_TEST_DIRECTORY"'));
    assert.ok(
      step.run.includes(
        'pnpm --filter @arkenivajs/benchmark-foundation test:integration:' + component,
      ),
    );
    assert.equal(
      scripts['test:integration:' + component],
      'node --test --test-concurrency=1 test/' +
        component +
        '-workload.' +
        workloadKind +
        '.test.mjs test/' +
        component +
        '-smoke.integration.test.mjs',
    );
    const retained = job.steps[index + 1];
    assert.ok(retained.uses.startsWith('actions/upload-artifact@'));
    assert.equal(
      retained.if,
      'always() && (steps.' +
        component +
        "-comparison.outcome == 'success' || steps." +
        component +
        "-comparison.outcome == 'failure')",
    );
    assert.equal(
      retained.with.path,
      '${{ runner.temp }}/' + component + '-smoke-evidence/**/*.json',
    );
    assert.equal(retained.with['if-no-files-found'], 'error');
    assert.equal(retained.with['retention-days'], 14);
    assert.equal(retained.with.name, component + '-smoke-node-${{ matrix.node }}');
  }
});

test('Performance campaigns remain explicit manual main-only work while functional gates stay automatic', () => {
  const functional = parse(readFileSync('.github/workflows/ci.yml', 'utf8'));
  const performance = parse(readFileSync('.github/workflows/performance.yml', 'utf8'));
  assert.deepEqual(Object.keys(performance.on), ['workflow_dispatch']);
  assert.deepEqual(performance.jobs['native-security'].strategy.matrix, {
    node: ['22.23.4', '24.22.1', '26.12.1'],
  });
  assert.deepEqual(performance.jobs['durable-identity'].strategy.matrix, {
    node: ['22.23.4', '24.22.1', '26.12.1'],
    postgres: ['17', '18'],
  });
  const identitySteps = performance.jobs['durable-identity'].steps as readonly {
    id?: string;
    run?: string;
    uses?: string;
    if?: string;
    with?: { path?: string; 'if-no-files-found'?: string };
  }[];
  assert.ok(
    identitySteps.some((step) => step.id === 'mfa-smoke' && step.run?.includes('umask 077')),
  );
  assert.ok(identitySteps.some((step) => step.id === 'mfa-offered'));
  const retained = identitySteps.find((step) => step.uses?.startsWith('actions/upload-artifact@'));
  assert.ok(retained);
  assert.ok(typeof retained.if === 'string');
  assert.ok(retained.if.startsWith('always() &&'));
  assert.ok(retained.if.includes("steps.mfa-offered.outcome == 'failure'"));
  assert.equal(retained.with?.['if-no-files-found'], 'error');
  for (const suffix of [
    '/mfa-runtime.json',
    '/mfa-offered-benchmark/report.json',
    '/mfa-offered-benchmark/*/*-offered-observations.json',
    '/mfa-offered-benchmark/*/*-offered-warmup-observations.json',
  ])
    assert.ok(retained.with?.path?.split('\n').some((path) => path.endsWith(suffix)));
  assert.ok(!retained.with?.path?.includes('otlp.jsonl'));
  const commands = (workflow: typeof performance) =>
    Object.values(workflow.jobs).flatMap((job: unknown) =>
      (job as { steps: readonly { run?: string }[] }).steps.flatMap((step) =>
        step.run ? [step.run] : [],
      ),
    );
  const automatic = commands(functional),
    manual = commands(performance);
  assert.ok(automatic.includes('pnpm verify'));
  assert.ok(automatic.includes('pnpm --filter @arkenivajs/benchmark-foundation test'));
  assert.ok(
    automatic.includes(
      'python3 packages/security-oauth-client/test/fixtures/run.py --test-only -- pnpm --filter @arkenivajs/example-postgres test:integration',
    ),
  );
  for (const tool of ['crypto', 'x509', 'mfa']) {
    assert.ok(
      manual.some((command) => command.includes('benchmark-foundation ' + tool + ' --smoke')),
    );
    assert.ok(
      !automatic.some((command) => command.includes('benchmark-foundation ' + tool + ' --smoke')),
    );
  }
  for (const job of Object.values(performance.jobs))
    assert.equal((job as { if: string }).if, "github.ref == 'refs/heads/main'");
});

test('SFTP integration requires real OpenSSH, host trust and packed consumers on all supported Node lines', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['sftp-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(job.strategy['fail-fast'], false);
  const commands = job.steps.flatMap((step: { run?: string }) => (step.run ? [step.run] : []));
  for (const command of [
    'pnpm --filter @arkenivajs/sftp test:integration',
    'pnpm --filter @arkenivajs/example-sftp test:integration',
    'pnpm test:packed:examples --integration sftp',
  ])
    assert.ok(commands.includes(command));
  const cleanup = job.steps.find((step: { run?: string }) =>
    step.run?.includes('sftp/test/fixtures/teardown.py'),
  );
  assert.ok(cleanup.if.includes('always()'));
  assert.ok(cleanup.if.includes('ARKENIVA_SFTP_FIXTURE'));
  const fixture = readFileSync('packages/sftp/test/fixtures/prepare.py', 'utf8');
  assert.ok(fixture.includes('StrictHostKeyChecking=yes'));
  assert.ok(fixture.includes('arkenivajs.fixture=sftp'));
  assert.ok(fixture.includes('--read-only'));
  assert.ok(fixture.includes('--memory'));
});

test('SAML ACS comparison checks signed responses and retains private evidence on every Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    step = job.steps.find((entry: { id?: string }) => entry.id === 'saml-acs'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE, '1');
  assert.equal(step.env.ARKENIVA_SAML_ACS_TEST_DIRECTORY, '${{ runner.temp }}/saml-acs-evidence');
  assert.ok(step.run.includes('umask 077'));
  assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_SAML_ACS_TEST_DIRECTORY"'));
  assert.ok(step.run.includes('test:integration:saml-acs'));
  assert.ok(!JSON.stringify(step).includes('continue-on-error'));
  assert.ok(scripts['test:integration:saml-acs'].includes('test/saml-acs.integration.test.mjs'));
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('saml-acs-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.saml-acs.outcome == 'success' || steps.saml-acs.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/saml-acs-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('SAML CI enforces the existing security coverage target and retains all required unit suites', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['standard-apis-unit'],
    step = job.steps.find((entry: { id?: string }) => entry.id === 'saml-coverage'),
    manifest = JSON.parse(readFileSync('packages/security-saml/package.json', 'utf8')),
    root = JSON.parse(readFileSync('package.json', 'utf8')),
    script = readFileSync('scripts/test-saml-coverage.mjs', 'utf8');
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.ok(job.strategy.matrix.package.includes('security-saml'));
  assert.equal(step.if, "matrix.package == 'security-saml'");
  assert.equal(step.run, 'pnpm --filter @arkenivajs/security-saml coverage');
  assert.equal(
    step.env.ARKENIVA_TEST_REPORT_DIRECTORY,
    '${{ runner.temp }}/saml-security-coverage',
  );
  assert.equal(step['continue-on-error'], undefined);
  assert.equal(manifest.scripts.coverage, 'node ../../scripts/test-saml-coverage.mjs');
  assert.equal(root.scripts['coverage:saml'], 'node scripts/test-saml-coverage.mjs');
  assert.ok(script.includes('--test-coverage-lines=95'));
  assert.ok(script.includes('--test-coverage-branches=95'));
  assert.ok(!script.includes('--test-coverage-exclude'));
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('saml-security-coverage-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.saml-coverage.outcome == 'success' || steps.saml-coverage.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/saml-security-coverage');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Nested LDAP comparisons use live fixture setup and retain private evidence before teardown', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['ldap-integration'],
    step = job.steps.find((entry: { id?: string }) => entry.id === 'ldap-groups-comparison'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE, '1');
  assert.equal(
    step.env.ARKENIVA_LDAP_GROUPS_TEST_DIRECTORY,
    '${{ runner.temp }}/ldap-groups-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_LDAP_GROUPS_TEST_DIRECTORY"'));
  assert.ok(step.run.includes('test:integration:ldap-groups'));
  assert.equal(step['continue-on-error'], undefined);
  assert.ok(
    scripts['test:integration:ldap-groups'].includes('test/ldap-groups-workload.unit.test.mjs'),
  );
  assert.ok(
    scripts['test:integration:ldap-groups'].includes('test/ldap-groups.integration.test.mjs'),
  );
  const index = job.steps.indexOf(step),
    setup = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('security-ldap/test/fixtures/prepare.py'),
    ),
    teardown = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('security-ldap/test/fixtures/teardown.py'),
    );
  assert.ok(setup >= 0 && setup < index && index < teardown);
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('ldap-groups-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.ldap-groups-comparison.outcome == 'success' || steps.ldap-groups-comparison.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/ldap-groups-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Fixed-offer LDAP group CI keeps private phase evidence and explicit shared-runner load', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['ldap-integration'],
    step = job.steps.find((entry: { id?: string }) => entry.id === 'ldap-groups-window'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_LDAP_BENCHMARK_DISPOSABLE, '1');
  assert.equal(step.env.ARKENIVA_LDAP_WINDOW_TEST_RATE, '1');
  assert.equal(
    step.env.ARKENIVA_LDAP_GROUPS_WINDOW_TEST_DIRECTORY,
    '${{ runner.temp }}/ldap-groups-window-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_LDAP_GROUPS_WINDOW_TEST_DIRECTORY"'));
  assert.ok(step.run.includes('test:integration:ldap-groups-sustained'));
  assert.equal(step['continue-on-error'], undefined);
  assert.ok(
    scripts['test:integration:ldap-groups-sustained'].includes(
      'test/ldap-groups-window-workload.unit.test.mjs',
    ),
  );
  assert.ok(
    scripts['test:integration:ldap-groups-sustained'].includes(
      'test/ldap-groups-sustained.integration.test.mjs',
    ),
  );
  const index = job.steps.indexOf(step),
    setup = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('security-ldap/test/fixtures/prepare.py'),
    ),
    teardown = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('security-ldap/test/fixtures/teardown.py'),
    );
  assert.ok(setup >= 0 && setup < index && index < teardown);
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('ldap-groups-window-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.ldap-groups-window.outcome == 'success' || steps.ldap-groups-window.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/ldap-groups-window-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Signed POST window CI retains checked observations with an explicit shared-runner offer rate', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    step = job.steps.find((entry: { id?: string }) => entry.id === 'saml-acs-window'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_SAML_BENCHMARK_DISPOSABLE, '1');
  assert.equal(step.env.ARKENIVA_SAML_WINDOW_TEST_RATE, '1');
  assert.equal(
    step.env.ARKENIVA_SAML_ACS_WINDOW_TEST_DIRECTORY,
    '${{ runner.temp }}/saml-acs-window-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_SAML_ACS_WINDOW_TEST_DIRECTORY"'));
  assert.ok(step.run.includes('test:integration:saml-acs-sustained'));
  assert.equal(step['continue-on-error'], undefined);
  assert.ok(
    scripts['test:integration:saml-acs-sustained'].includes(
      'test/saml-acs-window-workload.unit.test.mjs',
    ),
  );
  assert.ok(
    scripts['test:integration:saml-acs-sustained'].includes(
      'test/saml-acs-sustained.integration.test.mjs',
    ),
  );
  assert.ok(
    job.steps.findIndex((entry: { id?: string }) => entry.id === 'saml-acs') <
      job.steps.indexOf(step),
  );
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('saml-acs-window-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.saml-acs-window.outcome == 'success' || steps.saml-acs-window.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/saml-acs-window-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Shared GraphQL CI uses real production fixtures and retains both connection corpora', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['messaging-integration'],
    step = job.steps.find((entry: { id?: string }) => entry.id === 'graphql-shared-peers');
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK, '1');
  assert.equal(
    step.env.ARKENIVA_SHARED_TEST_DIRECTORY,
    '${{ runner.temp }}/graphql-shared-peer-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(step.run.includes('mkdir -m 700 "$ARKENIVA_SHARED_TEST_DIRECTORY"'));
  assert.ok(
    step.run.includes(
      'python3 packages/graphql/test/fixtures/run-production.py --shared-benchmark',
    ),
  );
  assert.equal(step['continue-on-error'], undefined);
  const index = job.steps.indexOf(step);
  const setup = job.steps.findIndex((entry: { run?: string }) => entry.run?.includes('prepare.py')),
    startup = job.steps.findIndex((entry: { run?: string }) => entry.run?.includes('up -d --wait'));
  assert.ok(setup >= 0 && setup < index);
  assert.ok(startup >= 0 && startup < index);
  assert.ok(
    job.steps.findIndex((entry: { run?: string }) => entry.run?.includes('compose.yaml down')) >
      index,
  );
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('graphql-shared-peers-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.graphql-shared-peers.outcome == 'success' || steps.graphql-shared-peers.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/graphql-shared-peer-evidence/**');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Depth denial CI keeps real HTTPS verification and bounded raw observations on every Node line', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    step = job.steps.find((entry: { id?: string }) => entry.id === 'graphql-depth'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE, '1');
  assert.equal(
    step.env.ARKENIVA_GRAPHQL_DEPTH_TEST_DIRECTORY,
    '${{ runner.temp }}/graphql-depth-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(
    step.run.includes(
      'pnpm --filter @arkenivajs/benchmark-foundation test:integration:graphql-depth',
    ),
  );
  assert.equal(step['continue-on-error'], undefined);
  assert.ok(scripts['test:integration:graphql-depth'].includes('test/graphql-depth.unit.test.mjs'));
  assert.ok(
    scripts['test:integration:graphql-depth'].includes('test/graphql-depth.integration.test.mjs'),
  );
  assert.ok(
    job.steps.findIndex((entry: { id?: string }) => entry.id === 'graphql-comparison') <
      job.steps.indexOf(step),
  );
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('graphql-depth-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.graphql-depth.outcome == 'success' || steps.graphql-depth.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/graphql-depth-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('PostgreSQL CI verifies GraphQL query counts and loader windows on both database majors', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs['postgres-integration'],
    step = job.steps.find((entry: { id?: string }) => entry.id === 'graphql-loader'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.deepEqual(job.strategy.matrix.postgres, ['17', '18']);
  assert.equal(step.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
  assert.equal(step.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE, '1');
  assert.equal(
    step.env.ARKENIVA_GRAPHQL_LOADER_TEST_DIRECTORY,
    '${{ runner.temp }}/graphql-loader-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(
    step.run.includes(
      'pnpm --filter @arkenivajs/benchmark-foundation test:integration:graphql-loader',
    ),
  );
  assert.doesNotMatch(step.run, /install -d|mkdir|--sustained-measure|--full/);
  assert.equal(step['continue-on-error'], undefined);
  for (const file of [
    'test/graphql-loader.unit.test.mjs',
    'test/graphql-loader.integration.test.mjs',
  ])
    assert.ok(scripts['test:integration:graphql-loader'].includes(file));
  const index = job.steps.indexOf(step),
    prepared = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('database-postgres/test/fixtures/prepare.py'),
    ),
    ready = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('database-postgres/test/fixtures/compose.yaml up'),
    ),
    stopped = job.steps.findIndex((entry: { run?: string }) =>
      entry.run?.includes('database-postgres/test/fixtures/compose.yaml down'),
    );
  assert.ok(prepared >= 0 && prepared < ready && ready < index && index < stopped);
  // The module checks native dispatch counts separately from the public consumer.
  const native = job.steps.findIndex(
    (entry: { run?: string }) =>
      entry.run ===
      'node --test packages/graphql/dist-test/integration/postgres.integration.test.js',
  );
  assert.ok(ready < native && native < stopped);
  assert.equal(job.steps[native].if, undefined);
  assert.equal(job.steps[native]['continue-on-error'], undefined);
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('graphql-loader-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.graphql-loader.outcome == 'success' || steps.graphql-loader.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/graphql-loader-evidence/**/*.json');
  assert.ok(retained.with.name.includes('${{ matrix.node }}-postgres-${{ matrix.postgres }}'));
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Routing startup CI retains actual compiler observations from fresh independent applications', () => {
  const workflow = parse(readFileSync('.github/workflows/ci.yml', 'utf8')),
    job = workflow.jobs.checks,
    step = job.steps.find((entry: { id?: string }) => entry.id === 'routing-startup'),
    scripts = JSON.parse(readFileSync('tools/benchmark/package.json', 'utf8')).scripts;
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.equal(step.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE, '1');
  assert.equal(
    step.env.ARKENIVA_ROUTING_STARTUP_TEST_DIRECTORY,
    '${{ runner.temp }}/routing-startup-evidence',
  );
  assert.ok(step.run.includes('umask 077'));
  assert.ok(
    step.run.includes(
      'pnpm --filter @arkenivajs/benchmark-foundation test:integration:routing-startup',
    ),
  );
  assert.doesNotMatch(step.run, /install -d|mkdir|--sustained-measure|--full/);
  assert.equal(step['continue-on-error'], undefined);
  assert.equal(
    scripts['test:integration:routing-startup'],
    'node --test --test-concurrency=1 test/routing-startup.integration.test.mjs',
  );
  const index = job.steps.indexOf(step),
    verified = job.steps.findIndex((entry: { run?: string }) => entry.run === 'pnpm verify');
  assert.ok(verified >= 0 && verified < index);
  const retained = job.steps.find((entry: { with?: { name?: string } }) =>
    entry.with?.name?.startsWith('routing-startup-node-'),
  );
  assert.equal(
    retained.if,
    "always() && (steps.routing-startup.outcome == 'success' || steps.routing-startup.outcome == 'failure')",
  );
  assert.equal(retained.uses, 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9');
  assert.equal(retained.with.path, '${{ runner.temp }}/routing-startup-evidence/**/*.json');
  assert.equal(retained.with['retention-days'], 14);
  assert.equal(retained.with['if-no-files-found'], 'error');
});

test('Report exports run against PostgreSQL and Redis together before both fixtures retire', () => {
  const job = parse(readFileSync('.github/workflows/ci.yml', 'utf8')).jobs['postgres-integration'];
  assert.deepEqual(job.strategy.matrix.node, ['22.23.4', '24.22.1', '26.12.1']);
  assert.deepEqual(job.strategy.matrix.postgres, ['17', '18']);
  const steps = job.steps as { run?: string; if?: string; 'continue-on-error'?: boolean }[];
  const locate = (command: string) => steps.findIndex((step) => step.run?.includes(command));
  const postgres = locate('database-postgres/test/fixtures/compose.yaml up');
  const prepared = locate('database-redis/test/fixtures/prepare.py');
  const redis = locate('database-redis/test/fixtures/compose.yaml up');
  const source = locate('pnpm --filter @arkenivajs/example-enterprise-tenant-api test:integration');
  const packed = locate('pnpm test:packed:examples --integration enterprise-tenant-api');
  const stopped = locate('database-redis/test/fixtures/compose.yaml down');
  const end = locate('database-postgres/test/fixtures/compose.yaml down');
  assert.ok(
    postgres >= 0 &&
      postgres < prepared &&
      prepared < redis &&
      redis < source &&
      source < packed &&
      packed < stopped &&
      stopped < end,
  );
  for (const index of [prepared, redis, source, packed]) {
    assert.equal(steps[index]!.if, undefined);
    assert.equal(steps[index]!['continue-on-error'], undefined);
  }
  assert.match(steps[redis]!.run!, /--wait --wait-timeout 90 redis$/);
  assert.equal(steps[stopped]!.if, "always() && env.REDIS_FIXTURE_DIRECTORY != ''");
});
