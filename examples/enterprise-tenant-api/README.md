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
