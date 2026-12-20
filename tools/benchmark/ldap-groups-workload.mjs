// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { checkServerIdentity } from 'node:tls';
import { isDeepStrictEqual } from 'node:util';
import { Client, EqualityFilter } from 'ldapts';
import { ldapSettings, nativeLdap } from './ldap-workload.mjs';

/** Use the pinned SDK over verified LDAPS for the fixed two-level cyclic group fixture. */
export function nativeLdapGroups(fixture) {
  ldapSettings(fixture);
  assert.equal(typeof fixture.caPem, 'string');
  assert.ok(
    fixture.caPem.length > 0 && Buffer.byteLength(fixture.caPem) <= 65536,
    'The owned LDAP trust bundle must be explicit and bounded',
  );
  return {
    ...nativeLdap(fixture),
    async getGroups(userDn) {
      assert.equal(typeof userDn, 'string');
      assert.ok(userDn.length > 0 && Buffer.byteLength(userDn) <= 2048);
      const client = new Client({
        url: fixture.url,
        timeout: 5000,
        connectTimeout: 5000,
        tlsOptions: {
          ca: fixture.caPem,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          checkServerIdentity: (_name, certificate) =>
            checkServerIdentity('127.0.0.1', certificate),
        },
      });
      try {
        await client.bind(fixture.bindDn, fixture.bindPassword);
        const visited = new Set([userDn]),
          groups = [];
        let current = [userDn];
        for (let depth = 0; current.length; depth++) {
          const next = [];
          for (const member of current) {
            let entries = 0,
              pages = 0;
            for await (const page of client.searchPaginated(fixture.groupBaseDn, {
              scope: 'sub',
              derefAliases: 'never',
              filter: new EqualityFilter({ attribute: 'member', value: member }),
              attributes: ['cn'],
              paged: { pageSize: 2 },
              sizeLimit: 3,
            })) {
              assert.ok(++pages <= 2, 'The fixed LDAP group page capacity is exceeded');
              assert.equal(page.searchReferences.length, 0);
              for (const entry of page.searchEntries) {
                assert.ok(++entries <= 2);
                const names = Array.isArray(entry.cn) ? entry.cn : [entry.cn];
                assert.equal(names.length, 1);
                assert.equal(typeof names[0], 'string');
                assert.ok(Buffer.byteLength(names[0]) > 0 && Buffer.byteLength(names[0]) <= 2048);
                assert.equal(typeof entry.dn, 'string');
                assert.ok(Buffer.byteLength(entry.dn) > 0 && Buffer.byteLength(entry.dn) <= 2048);
                if (visited.has(entry.dn)) continue;
                assert.ok(depth < 2 && groups.length < 2, 'The fixed LDAP group topology changed');
                visited.add(entry.dn);
                next.push(entry.dn);
                groups.push({ dn: entry.dn, name: names[0] });
              }
            }
          }
          current = next;
        }
        return groups;
      } finally {
        await client.unbind();
      }
    },
  };
}

/** Capture only the bounded projection needed to check the owned directory topology. */
export function ldapGroupProjection(groups) {
  assert.ok(Array.isArray(groups) && groups.length <= 2);
  const seen = new Set();
  return groups
    .map((group) => {
      assert.deepEqual(Object.keys(group).sort(), ['dn', 'name']);
      for (const value of [group.dn, group.name]) {
        assert.equal(typeof value, 'string');
        assert.ok(Buffer.byteLength(value) > 0 && Buffer.byteLength(value) <= 2048);
      }
      assert.equal(seen.has(group.dn), false);
      seen.add(group.dn);
      return { dn: group.dn, name: group.name };
    })
    .sort((left, right) => left.dn.localeCompare(right.dn));
}

/** Await a real directory traversal on every callback and clear private results on all exits. */
export async function prepareLdapGroups(
  service,
  fixture,
  { maxCalls = 120, checkedWindow = false } = {},
) {
  assert.equal(typeof checkedWindow, 'boolean');
  assert.ok(
    Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= (checkedWindow ? 4800 : 120),
  );
  const independent = nativeLdapGroups(fixture);
  let userDn,
    expected,
    calls = 0,
    verified = 0,
    active = false,
    finishing = false,
    closed = false;
  const close = () => {
    closed = true;
    userDn = undefined;
    expected = undefined;
  };
  try {
    const user = await service.findUser({ username: 'alice' }),
      nativeUser = await independent.findUser({ username: 'alice' });
    assert.ok(user && nativeUser);
    assert.ok(user.dn === nativeUser.dn && user.uid === 'alice' && nativeUser.uid === 'alice');
    userDn = nativeUser.dn;
    expected = ldapGroupProjection(await independent.getGroups(userDn));
    assert.ok(
      isDeepStrictEqual(expected.map((group) => group.name).sort(), ['company', 'engineering']),
      'The fixed LDAP group topology changed',
    );
    assert.ok(isDeepStrictEqual(ldapGroupProjection(await service.getGroups(userDn)), expected));
    assert.ok(
      isDeepStrictEqual(await service.getGroups('cn=*)(member=*),dc=foreign,dc=invalid'), []),
    );
  } catch (cause) {
    close();
    throw cause;
  }
  return {
    verification: {
      realNestedGroupsVerified: true,
      cyclicMembershipDeduplicated: true,
      foreignFilterDataRejected: true,
      fixtureGroupDepth: 2,
    },
    workload: {
      async resolveNestedGroups() {
        try {
          assert.equal(closed, false);
          assert.equal(finishing, false);
          assert.equal(active, false);
          assert.ok(calls < maxCalls, 'The fixed LDAP group callback capacity is exceeded');
          calls++;
          active = true;
          const result = await service.getGroups(userDn);
          assert.equal(closed, false);
          assert.ok(isDeepStrictEqual(ldapGroupProjection(result), expected));
          verified++;
          return true;
        } catch (cause) {
          close();
          throw cause;
        } finally {
          active = false;
        }
      },
    },
    async complete(expectedCalls) {
      try {
        assert.equal(closed, false);
        assert.equal(finishing, false);
        finishing = true;
        assert.equal(active, false);
        assert.ok(
          Number.isSafeInteger(expectedCalls) && expectedCalls >= 0 && expectedCalls <= maxCalls,
        );
        assert.equal(calls, expectedCalls);
        assert.equal(verified, expectedCalls);
        assert.ok(
          isDeepStrictEqual(ldapGroupProjection(await independent.getGroups(userDn)), expected),
        );
        assert.equal(closed, false);
        return {
          actualGroupCallbacks: calls,
          independentlyCheckedGroupResults: verified,
          fixtureGroupDepth: 2,
          groupsPerCallback: 2,
          independentFinalReadbacks: 1,
          retainedPrivateProjectionsAfterCompletion: 0,
          activeCallbacks: 0,
          nativeSearchCountMeasured: false,
        };
      } finally {
        close();
      }
    },
    close,
  };
}
