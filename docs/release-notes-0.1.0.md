# ArkenivaJS 0.1.0 draft release notes

This is the initial development version. All 61 packages are private and
share version `0.1.0`. There is no previous published version to migrate
from. Review the [compatibility evidence](compatibility.md) before choosing
a runtime or platform.

## Try the workspace

Use Node.js 24.22.1 with pnpm 12.15.0. Follow the
[workspace setup](../README.md) to install the pinned dependencies. Then
run the following commands at the repository root.

```sh
pnpm build
pnpm test:docs
pnpm test:packed:examples
```

The second command runs the example projects in the workspace. The third
tests consumers against actual package archives. For live services and
browser tests, check the prerequisites of each example separately. The
[testing guide](testing.md) describes the scope of workspace checks.

## Choose the application components

- Start with the [core lifecycle](api.md) and [typed configuration](../examples/configuration/README.md).
  Import the public ESM entry points. Register each plugin explicitly and
  await startup before accepting work. Stop the application on shutdown so
  providers can drain and release resources.
- The [CLI](../packages/cli/README.md) can create a service or add a
  dependency from the 60 runtime packages. Adding a dependency edits the
  application manifest. Install dependencies and configure the plugin
  separately.
- Choose [HTTP](../examples/hello-http/README.md), [GraphQL](graphql.md)
  or [native sockets](../examples/socket/README.md) for the application
  boundary. GraphQL subscriptions require a separate broker and revocation
  review. UDP delivery is best effort. Unix sockets require a supported
  POSIX environment.
- Select the required database, messaging, document and protocol adapters
  from the [executable guides](learning-path.md). A driver contract test
  alone cannot establish compatibility with a deployed server.

## Prepare a deployment

- Connect [TOTP](../packages/security-totp/README.md) and
  [WebAuthn](../packages/security-webauthn/README.md) to the application
  authority. Use durable, shared state for replay and challenge checks
  across replicas. Keep recovery HMAC keys in an external secret provider.
- For [tenant routing](../examples/tenant-routing/README.md), deploy the
  validated registry and restart the service. Existing processes retain
  their startup snapshots. Roll back by activating the previous content
  with a higher generation. The per-request capability limit defaults to
  1,000. Exceeding it returns HTTP 503 without a partial list.
- Keep error causes internal and use the safe error envelope at public
  boundaries. Review [technical usage events](../examples/metering/README.md)
  and [distributed tracing](../examples/distributed-tracing/README.md)
  before configuring external collectors.

## Verification limits

Live Oracle compatibility remains unverified. Local [SPID](../packages/identity-spid/README.md)
and [CIE](../packages/identity-cie/README.md) tests do not establish
federation accreditation. Treat optional integrations as experimental
until their own compatibility, security and performance checks pass.

For distribution, follow the [private preparation procedure](../CONTRIBUTING.md)
on the exact candidate commit. Match the archived package checksums to
the inspected artifacts and retain the workflow and dependency reports.
Publication requires separate approval. See the [license](../LICENSE) and
the individual package changelogs for redistribution terms and package changes.
