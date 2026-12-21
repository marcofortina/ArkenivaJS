# Tenant report exports

Run a disposable Fastify resource server with two simultaneous tenants and
one shared report identifier. A local OIDC issuer signs short-lived ES256
access tokens with a fresh key. The server verifies the token, derives the
tenant, checks recent MFA and writes spreadsheet-safe CSV to a tenant-specific
in-memory outbox. The repository and outbox in this run are **test doubles**.
The HTTP listener, signature checks, CSV codec and private JSONL exporter are real.

From the workspace root with a supported Node version and the pinned pnpm version:

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm --filter @arkenivajs/example-enterprise-tenant-api start
pnpm --filter @arkenivajs/example-enterprise-tenant-api test
pnpm test:packed:examples --example enterprise-tenant-api
```

The program prints `{"accepted":2,"events":2}`, drains the listener, closes
the issuer and removes its temporary files. An error exits with a nonzero
status without printing credentials or report contents. The disposable CLI
does not contact an external service or send mail.

## Request contract

Send `POST /reports` with an access token for `api://enterprise-reports`,
scope `reports:export` and a JSON body such as `{"id":"monthly"}`. Use a
lowercase letter or digit followed by up to 47 lowercase letters, digits
or hyphens. The example issuer requires the exact `urn:reports:mfa` context,
both password and OTP methods and an integer authentication time within
the preceding minute. Never copy this claim mapping to a different issuer
without verifying its contract.

Only the signed tenant claim selects a namespace. A caller cannot supply a
recipient, tenant, file path or query parameter. There is no cookie session
or login callback. Cookie authentication requires a separate session and
[CSRF policy](../postgres/http-security.md). Loopback HTTP and the generated
issuer are for local testing only.

A successful response is HTTP 200 with `{"accepted":true}`. The worker
rechecks the record revision, the user's permission and the verifier's
current assurance before dispatch. Invalid bodies return 400, invalid tokens
401 and insufficient permission or MFA 403. Foreign and unavailable reports
both produce 404. An unexpected dispatch error produces a safe 500 and no
automatic retry. Check the destination before retrying an ambiguous send.

The attachment uses the hex-encoded tenant namespace and validated report
ID. The exporter escapes spreadsheet formulas and limits output to 16 KiB.
On acceptance the usage record includes the observed CSV size and one
accepted operation. This size excludes transport overhead. Authorization
failures before tenant verification create no trusted usage. The tests also
check private response headers, liveness at `/livez`, readiness at `/readyz`
and isolation when both tenants request the same report concurrently.

## SMTP submission

The tests use OpenSSL and an ephemeral local SMTP server. Each run creates
an isolated certificate and random credentials. The test process temporarily
trusts the new certificate and restores its previous trust store on cleanup.
The mail plugin verifies TLS and authenticates before sending. No message
leaves loopback.

The server chooses the recipient from a fixed tenant map. It rejects a
foreign attachment namespace before attempting submission. Tests parse the
received MIME message and compare recipient, media type, name and CSV
contents. A positive receipt means the SMTP server accepted one recipient.
It does not prove delivery to an inbox.

## Two workers with PostgreSQL, Redis and SMTP

Use an isolated Linux test VM with Docker Compose, OpenSSL, Python 3 and
the privileges described in the [PostgreSQL](../../packages/database-postgres/test/fixtures/README.md)
and [Redis](../../packages/database-redis/test/fixtures/README.md) fixture guides.
The following commands require two new private directories outside the checkout.
Run them after building the workspace. Each runner passes its private settings
to its child without printing the connection strings.

```sh
pg="$HOME/report-postgres"
grants="$HOME/report-redis"
python3 packages/database-postgres/test/fixtures/prepare.py "$pg" --server-major 18
python3 packages/database-redis/test/fixtures/prepare.py "$grants"
python3 packages/database-postgres/test/fixtures/run.py "$pg/environment.json" docker compose -f packages/database-postgres/test/fixtures/compose.yaml up -d --wait postgres
python3 packages/database-redis/test/fixtures/run.py "$grants/environment.json" docker compose -p arkenivajs-report-grants -f packages/database-redis/test/fixtures/compose.yaml up -d --wait redis
python3 packages/database-postgres/test/fixtures/run.py "$pg/environment.json" python3 packages/database-redis/test/fixtures/run.py "$grants/environment.json" pnpm --filter @arkenivajs/example-enterprise-tenant-api test:integration
python3 packages/database-postgres/test/fixtures/run.py "$pg/environment.json" python3 packages/database-redis/test/fixtures/run.py "$grants/environment.json" pnpm test:packed:examples --integration enterprise-tenant-api
```

Expect one passing integration test per command. Both workers share the
issuer, PostgreSQL and Redis. Each owns its own authenticated connections
and HTTP listener. The test creates a random schema and uses named bindings
for tenant, owner and report. Transaction-local settings also enforce a
forced row security policy. A separate query deliberately omits the
application filters to test that policy and connection reuse.

An expiring Redis grant binds the signed token ID to issuer, subject and
tenant. The test revokes it from the other worker after the initial read.
A missing or mismatched grant rejects the request. The worker checks the
current revision and contents again before dispatch. Redis and PostgreSQL
are independent stores. This check is not a distributed transaction or
an exactly-once delivery guarantee. The local SMTP server must receive
exactly two reports. Neither revocation attempt may add another message.

Always stop both fixtures, including after a failure, then discard their
private test data and credentials in the disposable environment.

```sh
python3 packages/database-redis/test/fixtures/run.py "$grants/environment.json" docker compose -p arkenivajs-report-grants -f packages/database-redis/test/fixtures/compose.yaml down
python3 packages/database-postgres/test/fixtures/run.py "$pg/environment.json" docker compose -f packages/database-postgres/test/fixtures/compose.yaml down
```
