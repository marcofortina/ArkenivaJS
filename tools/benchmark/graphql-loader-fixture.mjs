// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { nativeSqlQuery, sqlQueryConnection } from './sql-query-workload.mjs';
import { assertLoaderSchema } from './graphql-loader-workload.mjs';

/** Create only one independently owned immutable synthetic dataset; never adopt an existing schema. */
export async function createGraphqlLoaderFixture(authority, connectionString) {
  const fixture = {
    ...authority,
    url: connectionString,
    schema: 'gql_loader_' + randomBytes(12).toString('hex'),
  };
  sqlQueryConnection(fixture);
  assertLoaderSchema(fixture.schema);
  const owner = await nativeSqlQuery(fixture),
    pool = owner.native();
  let created = false,
    closing,
    seed;
  const read = async () => ({
    customers: (
      await pool.query(
        `SELECT tenant, id, name FROM ${fixture.schema}.customers ORDER BY tenant, id`,
      )
    ).rows,
    orders: (
      await pool.query(
        `SELECT tenant, customer_id, description FROM ${fixture.schema}.orders ORDER BY tenant, customer_id`,
      )
    ).rows,
  });
  const close = () =>
    (closing ??= (async () => {
      const errors = [];
      try {
        if (created) await pool.query(`DROP SCHEMA ${fixture.schema} CASCADE`);
      } catch (error) {
        errors.push({
          stage: 'schema-retirement',
          code: /^[A-Z0-9_]{1,64}$/.test(error?.code) ? error.code : 'UNCLASSIFIED',
        });
      } finally {
        seed = undefined;
        try {
          await owner.close();
        } catch {
          errors.push({ stage: 'pool-retirement', code: 'UNCLASSIFIED' });
        }
      }
      if (errors.length)
        throw Object.assign(new Error('Owned GraphQL loader fixture cleanup failed'), {
          details: errors,
        });
    })());
  try {
    const version = (await pool.query('SHOW server_version_num')).rows[0].server_version_num,
      serverMajor = Math.floor(Number(version) / 10000);
    assert.ok([17, 18].includes(serverMajor));
    await pool.query(`CREATE SCHEMA ${fixture.schema}`);
    created = true;
    await pool.query(
      `CREATE TABLE ${fixture.schema}.customers (tenant text NOT NULL, id integer NOT NULL, name text NOT NULL, PRIMARY KEY (tenant,id))`,
    );
    await pool.query(
      `CREATE TABLE ${fixture.schema}.orders (tenant text NOT NULL, customer_id integer NOT NULL, description text NOT NULL, PRIMARY KEY (tenant,customer_id))`,
    );
    for (const tenant of [fixture.tenant, fixture.otherTenant]) {
      await pool.query(
        `INSERT INTO ${fixture.schema}.customers SELECT $1,id,$2 || ':' || id FROM generate_series(1,100) AS id`,
        [tenant, fixture.marker],
      );
      await pool.query(
        `INSERT INTO ${fixture.schema}.orders SELECT $1,id,$2 || ':' || id FROM generate_series(1,100) AS id`,
        [tenant, fixture.privateMarker],
      );
    }
    await pool.query(`INSERT INTO ${fixture.schema}.customers VALUES ($1,9999,$2)`, [
      fixture.otherTenant,
      fixture.marker,
    ]);
    seed = JSON.stringify(await read());
    return {
      fixture,
      serverMajor,
      close,
      async verifyUnchanged() {
        assert.ok(seed !== undefined);
        const current = await read();
        assert.equal(current.customers.length, 201);
        assert.equal(current.orders.length, 200);
        assert.ok(
          JSON.stringify(current) === seed,
          'The independently observed loader seed changed',
        );
        assert.equal(pool.waitingCount, 0);
        assert.equal(pool.idleCount, pool.totalCount);
        return {
          actualCustomerRows: 201,
          actualOrderRows: 200,
          independentSeedReadbackUnchanged: true,
          serverMajor,
          releaseGate: false,
        };
      },
    };
  } catch {
    await close();
    throw new Error('Owned GraphQL loader PostgreSQL preparation failed');
  }
}
