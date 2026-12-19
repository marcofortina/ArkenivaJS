// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

const require = createRequire(import.meta.url),
  consumer = createRequire(require.resolve('eslint/package.json')),
  manifest = consumer.resolve('minimatch/package.json'),
  installed = dirname(manifest);
// Exact unmodified npm release artifacts; the lockfile retains official integrity.
const officialHashes = {
  'LICENSE.md': '2c7c5d22ed5a8ee968c64757710979afcd77438c48b4a265b94e615babd8a901',
  'README.md': 'c608e03faa9adfc6de5e9f48ee799b2d8a96595952b2e16982d953af35f8d848',
  'dist/commonjs/assert-valid-pattern.d.ts':
    'ff8872a24ed233ed9b80a521c1c5214ee996f4d649f537a1e8d12196d9f83d77',
  'dist/commonjs/assert-valid-pattern.d.ts.map':
    '6bda19e78c29faff99d261fb630e1b28ae01f61dd429861535834ae4fdbb9d59',
  'dist/commonjs/assert-valid-pattern.js':
    'fcd3b0e6efee67b11249804cc64bf4d22c883395491f79bfb484869d61823600',
  'dist/commonjs/assert-valid-pattern.js.map':
    '93d366c74b6028b0b32b257a681cb52d6b1243113916fdd6c2a67daf597d69e3',
  'dist/commonjs/escape.d.ts': '64ca9306dbbeec3bda22d8bb01e139662f20c999ca0a0d2f103606f0a421021d',
  'dist/commonjs/escape.d.ts.map':
    '0043971cf1a598f23e931c98f8dc02fead0d2b74a57246163b3afcd23bde7725',
  'dist/commonjs/escape.js': '951ec60f05bb2ce5b802a81a25608b08b8fc6e972351152477aff6af8425c6dd',
  'dist/commonjs/escape.js.map': 'fa7cb18cad3b78f1e7c02de3a8f5ca84de3a5ecafafd9b85941ce4aaf45b8f20',
  'dist/commonjs/index.d.ts': '60d6bfd4f12c853ca58e0d1c7ff586a1e98cf999923c6bab006a4a376585fea1',
  'dist/commonjs/index.d.ts.map':
    '392a382ab604b8da4e14656acf1e1f0e20feb97219471dccc6eff43043bdf5f6',
  'dist/commonjs/index.js': '3a1b002635ceba395e129af8cb390d6d85da6ff3009fdec6d6eddc33faa6257d',
  'dist/commonjs/index.js.map': 'cb3922ca48e9c5a20ed723f5a34c543c5ba0b07b000f9fd17f35da886d04b1f7',
  'dist/commonjs/package.json': '8005a3491db7d92f36ac66369861589f9c47123d3a7c71e643fc2c06168cd45a',
  'dist/commonjs/unescape.d.ts': '7d3795e78cdc9079f6b03c6f85145f469582795af61134bbcf0568ae2e1476fe',
  'dist/commonjs/unescape.d.ts.map':
    'abfe2f1734fed209151ad26c9c53d956b74aa5ae8ad72c17128e382a2ea75e18',
  'dist/commonjs/unescape.js': '62202d293ceb3484667a75ad0d0a72f4d418288809bed1abf8ecf226ab8146b4',
  'dist/commonjs/unescape.js.map':
    '694a1c73834c58803cc7a490d2293b4a93e25b545a7b7528a0c69446b24dc97c',
  'dist/esm/assert-valid-pattern.d.ts':
    'ff8872a24ed233ed9b80a521c1c5214ee996f4d649f537a1e8d12196d9f83d77',
  'dist/esm/assert-valid-pattern.d.ts.map':
    '6bda19e78c29faff99d261fb630e1b28ae01f61dd429861535834ae4fdbb9d59',
  'dist/esm/assert-valid-pattern.js':
    '90e8d3327d573b9d2391edf03dc7d50c1c0b468d720a4c0fb4a08a36ee5c50dc',
  'dist/esm/assert-valid-pattern.js.map':
    '83dd43a7bb36f95e216c8473f43f731d9ce2d1a27cfc5246226efb8a1d5232d9',
  'dist/esm/escape.d.ts': '64ca9306dbbeec3bda22d8bb01e139662f20c999ca0a0d2f103606f0a421021d',
  'dist/esm/escape.d.ts.map': '0043971cf1a598f23e931c98f8dc02fead0d2b74a57246163b3afcd23bde7725',
  'dist/esm/escape.js': '866b7036b62593530a94d0ba5e491ba35b9f41adbccf5cde6174638ad5377592',
  'dist/esm/escape.js.map': '7ec140e93af28e51adb5cc898661059e95d30369ab48258af0ade040871850ce',
  'dist/esm/index.d.ts': '60d6bfd4f12c853ca58e0d1c7ff586a1e98cf999923c6bab006a4a376585fea1',
  'dist/esm/index.d.ts.map': '392a382ab604b8da4e14656acf1e1f0e20feb97219471dccc6eff43043bdf5f6',
  'dist/esm/index.js': '10de32724dc2c9971a1d6a4c3f78a992b8f5c8c1d140d7be092e9ca3eb0928d9',
  'dist/esm/index.js.map': '08cbc76bcb4a4fc203c2fc9d4d8a13342e7e3e2cbf14cab501a23041d08e7ddf',
  'dist/esm/package.json': '3ca9d4afd21425087cf31893b8f9f63c81b0b8408db5e343ca76e5f8aa26ab9a',
  'dist/esm/unescape.d.ts': '7d3795e78cdc9079f6b03c6f85145f469582795af61134bbcf0568ae2e1476fe',
  'dist/esm/unescape.d.ts.map': 'abfe2f1734fed209151ad26c9c53d956b74aa5ae8ad72c17128e382a2ea75e18',
  'dist/esm/unescape.js': 'be743543d520b616a924c9f58c1ff34413cc3bbb39d1ea4f234ce53b16a5554b',
  'dist/esm/unescape.js.map': 'b10d1a2b47b774062b670d303e63014f12dcab3b5a5d99713b32ea6f022cedfe',
  'package.json': '61fb2aeeb35887e9235d34ac6826005ee347406b93cc859e16d223bfdd2c8cca',
};
function officialRelease() {
  assert.equal(JSON.parse(readFileSync(manifest, 'utf8')).version, '11.0.10');
  for (const [name, expected] of Object.entries(officialHashes))
    assert.equal(
      createHash('sha256')
        .update(readFileSync(join(installed, name)))
        .digest('hex'),
      expected,
      name,
    );
}

test('Installed minimatch is the complete unmodified official fixed release', () => {
  officialRelease();
  assert.equal(JSON.parse(readFileSync(manifest, 'utf8')).license, 'BlueOak-1.0.0');
});

// Bound the child even if a future dependency regression makes synchronous matching stall.
const probe = String.raw`
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const manifest = process.argv[1], kind = process.argv[2],
  metadata = JSON.parse(readFileSync(manifest, 'utf8')),
  local = createRequire(manifest),
  engine = kind === 'CJS' ? local('minimatch') :
    await import(pathToFileURL(resolve(dirname(manifest), metadata.exports['.'].import.default)).href),
  { Minimatch, minimatch, braceExpand } = engine,
  optimizationLevel = 2;
assert.equal(metadata.version, '11.0.10');
const atLimit = new Minimatch(Array(6).fill('**/../a/b').join('/'), {
  optimizationLevel, braceExpandMax: 64,
});
assert.equal(atLimit.set.length, 64);
for (const options of [{optimizationLevel, braceExpandMax:64}, {optimizationLevel}])
  assert.throws(() => new Minimatch(Array(30).fill('**/../a/b').join('/'), options),
    error => error instanceof RangeError && /too many patterns/.test(error.message));
const expanded = braceExpand('{a,b,c,d}{a,b,c,d}{a,b,c,d}{a,b,c,d}', {braceExpandMax:64});
assert.equal(expanded.length, 64);
assert.equal(new Set(expanded).size, 64);
assert.equal(expanded.every(value => /^[abcd]{4}$/.test(value)), true);
const small = new Minimatch('**/../a/b/**/../c/d', {optimizationLevel});
assert.equal(small.set.length, 4);
assert.equal(small.match('../a/b/../c/d'), true);
assert.equal(small.match('x/a/b/y/c/d'), true);
const alternatives = Array.from({length:1000}, (_, index) => 'a' + index),
  large = new Minimatch('{x,*}/{' + alternatives.join(',') + '}', {optimizationLevel});
assert.equal(large.match('x/a5'), true);
assert.equal(large.match('y/a999'), true);
assert.equal(large.match('.y/a5'), false);
assert.equal(large.match('y/missing'), false);
const pattern = Array(40).fill('**/a').join('/') + '/**/target.js',
  prefix = Array(40).fill('a').join('/'),
  partial = new Minimatch(pattern, {partial:true});
assert.equal(partial.match(prefix), true);
assert.equal(partial.match(prefix + '/.private'), false);
assert.equal(new Minimatch(pattern).match(prefix + '/target.js'), true);
for (const optimizationLevel of [0,1,2]) {
  assert.equal(minimatch('a/example.js', 'a/*.js', {optimizationLevel}), true);
  assert.equal(minimatch('a/example.ts', 'a/*.js', {optimizationLevel}), false);
  assert.equal(minimatch('a/.hidden.js', 'a/*.js', {optimizationLevel}), false);
}
assert.equal(minimatch('a/b/', 'a/b/*(x)'), false);
process.stdout.write(JSON.stringify({kind, atLimitAlternatives:64, amplificationRejected:true,
  largeAlternativeMatching:true, boundedPartialMatching:true, ordinaryMatching:true}) + '\n');
`;
for (const kind of ['ESM', 'CJS'])
  test(
    kind + ' official preprocessing and matching bounds preserve positive and negative semantics',
    { timeout: 15000 },
    () => {
      officialRelease();
      const result = spawnSync(
        process.execPath,
        ['--max-old-space-size=128', '--input-type=module', '--eval', probe, manifest, kind],
        {
          env: { LANG: 'C.UTF-8', TZ: 'UTC', NODE_ENV: 'test' },
          encoding: 'utf8',
          timeout: 10000,
          maxBuffer: 65536,
        },
      );
      assert.equal(result.error, undefined);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stderr, '');
      assert.deepEqual(JSON.parse(result.stdout), {
        kind,
        atLimitAlternatives: 64,
        amplificationRejected: true,
        largeAlternativeMatching: true,
        boundedPartialMatching: true,
        ordinaryMatching: true,
      });
    },
  );
