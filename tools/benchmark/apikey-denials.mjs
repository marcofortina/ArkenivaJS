// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { KitError } from '@arkenivajs/core';
import { isNativeApiKeyDenial } from './apikey-native.mjs';

/** Change one secret character while retaining the owned key ID and valid wire shape. */
export function wrongApiKeySecret(token) {
  assert.match(
    token,
    /^ak1\.[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.[A-Za-z0-9_-]{43}$/,
  );
  const parts = token.split('.');
  parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
  return parts.join('.');
}

/** Provider errors, malformed results and successful authentication are never expected denial. */
export async function expectApiKeyDenial(mode, verify, token, context) {
  assert.ok(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].includes(mode));
  assert.equal(typeof verify, 'function');
  let denied = false;
  try {
    await verify(token, context);
  } catch (error) {
    if (
      mode === 'BASELINE'
        ? isNativeApiKeyDenial(error)
        : error instanceof KitError && error.code === 'EK_APIKEY_INVALID'
    )
      denied = true;
    else throw error;
  }
  assert.equal(denied, true, 'The fixed rejection corpus was accepted');
  return { denied: true };
}
