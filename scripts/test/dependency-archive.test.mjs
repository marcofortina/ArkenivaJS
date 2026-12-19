// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { setImmediate } from 'node:timers';

const kafka = createRequire(
  new URL('../../packages/messaging-kafka/package.json', import.meta.url),
);
const sdk = createRequire(kafka.resolve('@confluentinc/kafka-javascript/package.json'));
const native = createRequire(sdk.resolve('@mapbox/node-pre-gyp/package.json'));
const tar = native('tar');
const install = native('./lib/install.js');
const pack = native('./lib/package.js');
const payload = Buffer.from('Archive installation fixture; never load as a native module.\n');

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'arkeniva-archive-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const input = join(directory, 'input');
  await mkdir(join(input, 'module'), { recursive: true });
  await writeFile(join(input, 'module', 'archive_fixture.node'), payload);
  const archive = join(directory, 'fixture.tgz');
  await tar.create({ cwd: input, file: archive, gzip: true }, ['module']);
  const target = join(directory, 'installed');
  const gyp = {
    package_json: {
      name: 'archive-fixture',
      version: '1.0.0',
      main: 'index.js',
      binary: {
        module_name: 'archive_fixture',
        module_path: target,
        host: pathToFileURL(directory + '/').href,
        package_name: 'fixture.tgz',
      },
    },
    opts: { 'fallback-to-build': false, 'update-binary': true },
    todo: [],
  };
  return { directory, archive, target, gyp };
}

async function invoke(operation, gyp) {
  let calls = 0;
  const error = await new Promise((resolve) => {
    operation(gyp, [], (value) => {
      calls++;
      resolve(value);
    });
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls, 1, 'An archive operation must finish exactly once');
  return error;
}

async function server(t, response) {
  const instance = createServer(response);
  await new Promise((resolve) => instance.listen(0, '127.0.0.1', resolve));
  t.after(
    () =>
      new Promise((resolve) => {
        instance.closeAllConnections();
        instance.close(resolve);
      }),
  );
  const key = 'npm_config_archive_fixture_binary_host_mirror';
  const previous = process.env[key];
  process.env[key] = 'http://127.0.0.1:' + instance.address().port + '/';
  t.after(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
}

test(
  'Patched native installer reports local success only after archive writes finish',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t);
    assert.equal(await invoke(install, f.gyp), undefined);
    assert.deepEqual(await readFile(join(f.target, 'archive_fixture.node')), payload);
    assert.deepEqual(f.gyp.todo, []);
  },
);

test(
  'Patched native installer rejects missing, empty and corrupt local archives',
  { timeout: 5000 },
  async (t) => {
    for (const kind of ['missing', 'empty', 'corrupt']) {
      await t.test(kind, async (t) => {
        const f = await fixture(t);
        if (kind === 'missing') await rm(f.archive);
        else if (kind === 'empty') await writeFile(f.archive, gzipSync(Buffer.alloc(1024)));
        else await writeFile(f.archive, 'Not a valid archive');
        assert.ok((await invoke(install, f.gyp)) instanceof Error);
        assert.deepEqual(f.gyp.todo, [], 'Archive failure cannot silently enable source fallback');
      });
    }
  },
);

test(
  'Patched native installer awaits downloaded extraction and propagates transport errors',
  { timeout: 5000 },
  async (t) => {
    for (const kind of ['valid', 'corrupt', 'disconnected']) {
      await t.test(kind, async (t) => {
        const f = await fixture(t);
        const bytes =
          kind === 'corrupt' ? Buffer.from('Invalid archive') : await readFile(f.archive);
        await server(t, (_request, response) => {
          if (kind === 'disconnected') {
            response.write(bytes.subarray(0, 20));
            response.destroy();
          } else response.end(bytes);
        });
        const error = await invoke(install, f.gyp);
        if (kind === 'valid') {
          assert.equal(error, undefined);
          assert.deepEqual(await readFile(join(f.target, 'archive_fixture.node')), payload);
        } else assert.ok(error instanceof Error);
      });
    }
  },
);

test('Native installation retains explicit source-build and fallback choices', async (t) => {
  for (const setting of ['build-from-source', 'fallback-to-build']) {
    await t.test(setting, async (t) => {
      const f = await fixture(t);
      await writeFile(f.archive, 'Invalid archive');
      f.gyp.opts[setting] = true;
      assert.equal(await invoke(install, f.gyp), undefined);
      assert.deepEqual(f.gyp.todo, [{ name: 'build', args: ['rebuild'] }]);
    });
  }
});

test(
  'Authenticated native extraction propagates archive completion and failure',
  { timeout: 5000 },
  async (t) => {
    for (const valid of [true, false]) {
      await t.test(valid ? 'Valid archive' : 'Corrupt archive', async (t) => {
        const f = await fixture(t);
        await server(t, (_request, response) => {
          response.writeHead(403);
          response.end();
        });
        for (const key of ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY']) {
          const previous = process.env[key];
          process.env[key] = randomUUID();
          t.after(() => {
            if (previous === undefined) delete process.env[key];
            else process.env[key] = previous;
          });
        }
        const body = valid ? await readFile(f.archive) : Buffer.from('Invalid archive');
        const s3 = native('./lib/util/s3_setup.js');
        t.mock.method(s3, 'detect', () => ({ bucket: 'fixture', prefix: '' }));
        t.mock.method(s3, 'get_s3', () => ({
          getObject: (_options, callback) => callback(null, { Body: body }),
        }));
        const error = await invoke(install, f.gyp);
        if (valid) {
          assert.equal(error, undefined);
          assert.deepEqual(await readFile(join(f.target, 'archive_fixture.node')), payload);
        } else assert.ok(error instanceof Error);
      });
    }
  },
);

test(
  'Native package creation awaits the tar promise and returns filesystem failures',
  { timeout: 5000 },
  async (t) => {
    const f = await fixture(t);
    const cwd = process.cwd();
    process.chdir(f.directory);
    try {
      await mkdir(f.target);
      await writeFile(join(f.target, 'archive_fixture.node'), payload);
      assert.equal(await invoke(pack, f.gyp), undefined);
      const staged = join(f.directory, 'build/stage/fixture.tgz');
      const output = join(f.directory, 'unpacked');
      await mkdir(output);
      await tar.extract({ file: staged, cwd: output, strip: 1, strict: true });
      assert.deepEqual(await readFile(join(output, 'archive_fixture.node')), payload);

      native('./lib/testbinary.js');
      const validationModule = native.cache[native.resolve('./lib/testbinary.js')];
      let validations = 0;
      t.mock.method(validationModule, 'exports', (_gyp, _argv, callback) => {
        validations++;
        readFile(join(f.target, 'archive_fixture.node')).then((bytes) => {
          assert.deepEqual(bytes, payload);
          callback();
        }, callback);
      });
      const testing = native('./lib/testpackage.js');
      t.after(() => {
        delete native.cache[native.resolve('./lib/testpackage.js')];
      });
      await rm(f.target, { recursive: true });
      assert.equal(await invoke(testing, f.gyp), undefined);
      assert.equal(validations, 1, 'Validate the binary only after extraction completes');
      await writeFile(staged, 'Invalid archive');
      assert.ok((await invoke(testing, f.gyp)) instanceof Error);
      assert.equal(validations, 1, 'A corrupt archive cannot reach binary validation');

      await rm(join(f.directory, 'build'), { recursive: true });
      await writeFile(join(f.directory, 'build'), 'Cannot create a directory here');
      assert.ok((await invoke(pack, f.gyp)) instanceof Error);
    } finally {
      process.chdir(cwd);
    }
  },
);

test('Both ExcelJS archive helpers retain real synchronous glob expansion', async (t) => {
  const xlsx = createRequire(new URL('../../packages/data-xlsx/package.json', import.meta.url));
  const excel = createRequire(xlsx.resolve('exceljs/package.json'));
  const archiver = createRequire(excel.resolve('archiver/package.json'));
  const zip = createRequire(archiver.resolve('zip-stream/package.json'));
  const directory = await mkdtemp(join(tmpdir(), 'arkeniva-glob-{fixture}-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(join(directory, 'nested'));
  for (const name of ['keep.txt', 'nested/keep.txt', 'nested/drop.txt', 'skip.txt'])
    await writeFile(join(directory, name), name);
  for (const require of [archiver, zip]) {
    const helper = require('archiver-utils');
    assert.deepEqual(
      helper.file
        .expand({ cwd: directory, ignore: ['**/skip.txt'] }, ['**/*.txt', '!nested/drop.txt'])
        .sort(),
      ['keep.txt', 'nested/keep.txt'],
    );
    assert.deepEqual(helper.file.expand({ cwd: directory }, ['missing.*']), []);
  }
});
