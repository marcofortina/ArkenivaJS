// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createIssuer } from './http-issuer.mjs';
import { createHttpTlsFixture } from './http-tls.mjs';
import { nativeSqlQuery } from './sql-query-workload.mjs';

/** Own only a random synthetic schema, local signing authority and disposable TLS material. */
export async function createGraphqlSustainedFixture() {
  assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
  const databaseUrl = process.env.ARKENIVA_POSTGRES_URL;
  assert.equal(typeof databaseUrl, 'string');
  const schema = 'gqlbench_' + randomBytes(12).toString('hex');
  let database,
    issuer,
    tls,
    created = false,
    closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      if (created) await database.native().query(`DROP SCHEMA ${schema} CASCADE`);
    } finally {
      try {
        await database?.close();
      } finally {
        try {
          await issuer?.close();
        } finally {
          await tls?.close();
        }
      }
    }
  };
  try {
    database = await nativeSqlQuery({ url: databaseUrl });
    const version = (await database.native().query('SHOW server_version')).rows[0].server_version;
    assert.ok(/^(17|18)\./.test(version));
    await database.native().query(`CREATE SCHEMA ${schema}`);
    created = true;
    await database
      .native()
      .query(
        `CREATE TABLE ${schema}.customers (tenant text NOT NULL, id integer NOT NULL, PRIMARY KEY(tenant,id)); CREATE TABLE ${schema}.orders (tenant text NOT NULL, customer_id integer NOT NULL, description text NOT NULL); CREATE TABLE ${schema}.receipts (tenant text NOT NULL, key text NOT NULL, result bigserial NOT NULL, PRIMARY KEY(tenant,key))`,
      );
    for (const tenant of ['owned-first', 'owned-second']) {
      await database
        .native()
        .query(`INSERT INTO ${schema}.customers SELECT $1,id FROM generate_series(1,100) id`, [
          tenant,
        ]);
      await database
        .native()
        .query(
          `INSERT INTO ${schema}.orders SELECT $1,id,$1 || '-private-order-' || id FROM generate_series(1,100) id`,
          [tenant],
        );
    }
    issuer = await createIssuer();
    tls = await createHttpTlsFixture();
    const tokens = await Promise.all(
      ['owned-first', 'owned-second'].map((tenant) =>
        issuer.token({ claims: { tenant_id: tenant, scope: 'orders:read orders:write' } }),
      ),
    );
    const readOnlyToken = await issuer.token({
      claims: { tenant_id: 'owned-first', scope: 'orders:read' },
    });
    const tokenParts = tokens[0].split('.');
    tokenParts[2] = (tokenParts[2][0] === 'A' ? 'B' : 'A') + tokenParts[2].slice(1);
    return {
      fixture: Object.freeze({
        databaseUrl,
        schema,
        postgresVersion: version,
        issuer: issuer.origin,
        audience: issuer.audience,
        tokens,
        readOnlyToken,
        invalidToken: tokenParts.join('.'),
        tenants: ['owned-first', 'owned-second'],
        privateKeyFile: tls.privateKeyFile,
        certificateFile: tls.certificateFile,
        ca: (await readFile(tls.certificateFile)).toString('base64'),
      }),
      async observe() {
        const result = await database
          .native()
          .query(
            `SELECT tenant,count(*)::integer AS receipts FROM ${schema}.receipts GROUP BY tenant ORDER BY tenant`,
          );
        return {
          receipts: result.rows.reduce((sum, row) => sum + row.receipts, 0),
          tenantCount: result.rows.length,
        };
      },
      close,
    };
  } catch (error) {
    await close();
    throw error;
  }
}
