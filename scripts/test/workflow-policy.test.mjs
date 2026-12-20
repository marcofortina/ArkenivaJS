// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parse, stringify } from 'yaml';
import { readFileSync, readdirSync } from 'node:fs';
import { validateWorkflow } from '../workflow-policy.mjs';

const fixture = () => ({
  on: { push: { branches: ['main'] } },
  permissions: { contents: 'read' },
  jobs: {
    checks: {
      'runs-on': 'ubuntu-latest',
      steps: [
        { uses: 'actions/checkout@' + 'a'.repeat(40), with: { 'persist-credentials': false } },
        { run: 'node scripts/smoke.mjs' },
      ],
    },
  },
});

test('Every repository workflow parses and satisfies the execution policy', () => {
  const directory = new URL('../../.github/workflows/', import.meta.url);
  const names = readdirSync(directory).filter((name) => /\.ya?ml$/.test(name));
  assert.ok(names.length > 0);
  for (const name of names)
    assert.doesNotThrow(() =>
      validateWorkflow(name, readFileSync(new URL(name, directory), 'utf8')),
    );
});

test('Native fixture opt-ins stay on each CI command that requires them', () => {
  const workflow = parse(
    readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8'),
  );
  const steps = Object.values(workflow.jobs).flatMap((job) => job.steps);
  for (const [command, variable] of [
    ['socket-udp-shutdown', 'ARKENIVA_SOCKET_UDP_SHUTDOWN_DISPOSABLE'],
    ['socket-slow-reader', 'ARKENIVA_SOCKET_SLOW_READER_DISPOSABLE'],
    ['saml', 'ARKENIVA_SAML_BENCHMARK_DISPOSABLE'],
    ['saml-sustained', 'ARKENIVA_SAML_BENCHMARK_DISPOSABLE'],
    ['saml-acs', 'ARKENIVA_SAML_BENCHMARK_DISPOSABLE'],
    ['saml-acs-sustained', 'ARKENIVA_SAML_BENCHMARK_DISPOSABLE'],
    ['ldap', 'ARKENIVA_LDAP_BENCHMARK_DISPOSABLE'],
    ['ldap-sustained', 'ARKENIVA_LDAP_BENCHMARK_DISPOSABLE'],
    ['ldap-groups', 'ARKENIVA_LDAP_BENCHMARK_DISPOSABLE'],
    ['ldap-groups-sustained', 'ARKENIVA_LDAP_BENCHMARK_DISPOSABLE'],
    ['graphql-depth', 'ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE'],
    ['graphql-loader', 'ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE'],
    ['mongodb', 'ARKENIVA_MONGODB_BENCHMARK_DISPOSABLE'],
    ['mongodb-sustained', 'ARKENIVA_MONGODB_BENCHMARK_DISPOSABLE'],
  ]) {
    const invocation = 'pnpm --filter @arkenivajs/benchmark-foundation test:integration:' + command,
      selected = steps.flatMap((step) =>
        (step.run?.split(/\r?\n/) ?? [])
          .filter((line) => line.trim() === invocation)
          .map(() => step),
      );
    assert.equal(
      selected.length,
      1,
      command + ' must appear exactly once as a standalone native CI command',
    );
    assert.equal(selected[0].env?.[variable], '1', command + ' requires its fixture opt-in');
  }
});

test('DNS coverage builds its real authority and SDK example before executing the gate', () => {
  const workflow = parse(
    readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8'),
  );
  const steps = workflow.jobs['standard-apis-unit'].steps;
  const build = steps.findIndex(
    (step) => step.run === "pnpm --filter '@arkenivajs/example-dns...' build",
  );
  const coverage = steps.findIndex(
    (step) => step.name === 'Enforce isolated data and DNS coverage',
  );
  assert.ok(build >= 0 && coverage > build, 'Build the DNS fixture before package coverage');
  assert.equal(steps[build].if, "matrix.package == 'dns'");
  const example = JSON.parse(
    readFileSync(new URL('../../examples/dns/package.json', import.meta.url), 'utf8'),
  );
  assert.equal(example.name, '@arkenivajs/example-dns');
  assert.equal(example.dependencies['@arkenivajs/dns'], 'workspace:*');
  assert.ok(example.scripts.build.includes('tsconfig.test.json'));
});

test('Job environment rejects unavailable runner contexts while step environment may resolve them', () => {
  for (const expression of [
    '${{ runner.temp }}',
    "${{ runner['temp'] }}",
    '${{ steps.prepare.outputs.directory }}',
    '${{ env.ROOT }}',
    '${{ job.status }}',
  ]) {
    const value = fixture();
    value.jobs.checks.env = { REPORT_DIRECTORY: expression };
    assert.throws(
      () => validateWorkflow('ci.yml', stringify(value)),
      /Job environment cannot reference/,
    );
  }
  const value = fixture();
  value.jobs.checks.steps[0].env = { REPORT_DIRECTORY: '${{ runner.temp }}' };
  assert.doesNotThrow(() => validateWorkflow('ci.yml', stringify(value)));
  value.jobs.checks.env = { NODE_VERSION: '${{ matrix.node }}' };
  assert.doesNotThrow(() => validateWorkflow('ci.yml', stringify(value)));
});
test('Workflow policy rejects untrusted triggers, mutable actions and hidden failure suppression', () => {
  assert.deepEqual(validateWorkflow('ci.yml', stringify(fixture())), { jobs: 1, actions: 1 });
  const changes = [
    (value) => {
      value.on = { pull_request: {} };
    },
    (value) => {
      value.on.push.branches = ['development'];
    },
    (value) => {
      value.on.push.paths = ['docs/**'];
    },
    (value) => {
      value.permissions.contents = 'write';
    },
    (value) => {
      value.jobs.checks.permissions = { contents: 'write' };
    },
    (value) => {
      value.jobs.checks['continue-on-error'] = true;
    },
    (value) => {
      value.jobs.checks.steps[0].uses = 'actions/checkout@main';
    },
    (value) => {
      value.jobs.checks.steps[0].with['persist-credentials'] = true;
    },
    (value) => {
      value.jobs.checks.steps[1]['continue-on-error'] = true;
    },
  ];
  for (const change of changes) {
    const value = fixture();
    change(value);
    assert.throws(() => validateWorkflow('ci.yml', stringify(value)));
  }
});
test('Scheduled/manual checks stay on main and only the CodeQL job may upload security events', () => {
  const value = fixture();
  value.on = { workflow_dispatch: null, schedule: [{ cron: '19 4 * * 1' }] };
  assert.throws(() => validateWorkflow('compatibility.yml', stringify(value)));
  value.jobs.checks.if = "github.ref == 'refs/heads/main'";
  assert.doesNotThrow(() => validateWorkflow('compatibility.yml', stringify(value)));
  value.jobs.codeql = value.jobs.checks;
  delete value.jobs.checks;
  value.jobs.codeql.permissions = { actions: 'read', contents: 'read', 'security-events': 'write' };
  assert.doesNotThrow(() => validateWorkflow('security.yml', stringify(value)));
  assert.throws(() => validateWorkflow('compatibility.yml', stringify(value)));
});
