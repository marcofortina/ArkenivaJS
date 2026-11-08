<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Authenticated metadata lookup comparison

The lookup fixture compares the public tenant routing `api.resolve` method with
a stock Map over the same valid 1, 100 or 10,000-binding registry. Both functions
share one actual application and authentication authority. Real signed bearer
tokens are verified before obtaining the authority's tenant contexts; every
lookup revalidates their provenance and current membership. Constructed objects,
clones, executable properties and proxies cannot supply a trusted context.

Both return fresh immutable resolution metadata for a bound operation and null
for a missing operation or unbound authenticated tenant. Neither lookup executes
a handler, transformer or upstream, performs provider I/O, or authorizes a
business action. The application must still authorize an action before dispatch;
metadata resolution does not grant its required scopes or MFA assurance.

Run the finite conformance tests from the workspace root with built dependencies:

```sh
pnpm --filter @arkenivajs/benchmark-foundation test:integration:routing-lookup
```

These tests cover first/last bindings, missing operations, invalid signed tokens,
forged contexts, live membership revocation and closed application refusal. Each
fixture starts an owned HTTPS application and local issuer and retires their
listeners and temporary TLS material. Handler effects must remain zero and the
startup provider must load exactly once.

This fixture currently establishes functional comparability only. It records no
latency samples, CPU/RSS or throughput and does not establish the provisional
lookup latency budget. Startup validation, token verification and HTTP/TLS work
are outside the intended lookup-only callback boundary. Sharing the real
application makes the native reference unsuitable as a bare-upstream module
memory or whole-application startup baseline. Sustained HTTP profiles, ordinary
SDK production costs, repeated calibration and release acceptance remain separate.
