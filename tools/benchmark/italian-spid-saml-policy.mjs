// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
export {
  italianEidModes as spidSamlModes,
  italianEidOffers as spidSamlOffers,
  qualifyingItalianEidLoad as qualifyingSpidSamlLoad,
  selectItalianEidRate as selectSpidSamlRate,
  readItalianEidEnvironment as readSpidSamlEnvironment,
} from './italian-eid-policy.mjs';

/** Report qualification never changes the declared execution budget or trusts resource presence. */
export function spidSamlReportQualification(policy, timed = false) {
  assert.ok(['verify', 'smoke', 'measure'].includes(policy));
  assert.equal(typeof timed, 'boolean');
  const measured = policy === 'measure';
  return {
    classification: measured ? 'CONTROLLED_MEASUREMENT' : 'FUNCTIONAL_PROBE',
    measured,
    timed,
    releaseGate: false,
  };
}

/** Bounds never change the selected native SAML provider's capacity or replay policy. */
export function italianSpidSamlPlan(args) {
  assert.ok(['--verify', '--smoke', '--measure'].includes(args[0]));
  const options = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(
      ['--output', '--rates', '--concurrency', '--seed', '--environment'].includes(args[index]),
    );
    assert.ok(!options.has(args[index]) && typeof args[index + 1] === 'string');
    options.set(args[index], args[index + 1]);
  }
  const output = options.get('--output'),
    rates = (options.get('--rates') ?? (args[0] === '--measure' ? '' : '1')).split(',').map(Number),
    concurrency = Number(options.get('--concurrency') ?? 1),
    seed = Number(options.get('--seed') ?? 137),
    environmentFile = options.get('--environment');
  assert.ok(output && resolve(output) === output);
  assert.ok(
    rates.length >= 1 &&
      rates.length <= 4 &&
      rates.every(
        (rate, index) =>
          Number.isSafeInteger(rate) &&
          rate >= 1 &&
          rate <= 10 &&
          (index === 0 || rate > rates[index - 1]),
      ),
  );
  assert.ok(Number.isSafeInteger(concurrency) && concurrency >= 1 && concurrency <= 8);
  assert.ok(Number.isSafeInteger(seed) && seed > 0 && seed <= 0xffffffff);
  assert.ok(
    environmentFile && resolve(environmentFile) === environmentFile,
    'Supply actual bounded runner metadata',
  );
  return {
    kind: args[0].slice(2),
    output,
    rates,
    concurrency,
    seed,
    environmentFile,
    calibration: { warmupSeconds: 1, measuredSeconds: 5 },
    profile:
      args[0] === '--measure'
        ? { warmupSeconds: 60, measuredSeconds: 180 }
        : args[0] === '--smoke'
          ? { warmupSeconds: 1, measuredSeconds: 2 }
          : { warmupSeconds: 0, measuredSeconds: 0 },
  };
}
