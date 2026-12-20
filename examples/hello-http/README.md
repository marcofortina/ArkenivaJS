# Typed HTTP service and outbound client

Prerequisites: Node.js 24, the pinned pnpm version and `curl` for the CLI verification. No external database or credential is needed. From the workspace root:

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm --filter @arkenivajs/example-hello-http start
```

In a second terminal:

```sh
curl -fsS http://127.0.0.1:8080/hello/Ada
curl -fsS http://127.0.0.1:8080/proxy/Ada
curl -fsS http://127.0.0.1:8080/livez
curl -fsS http://127.0.0.1:8080/readyz
```

The first two calls return `{"greeting":"Hello Ada"}`. The proxy route calls the typed outbound client against an explicitly permitted local origin. It forwards the handler's cancellation signal. The health endpoints return `live` and `ready` status objects without dependency internals. An unknown path returns a 404 safe error envelope; malformed requests return `EK_HTTP_VALIDATION` without exposing submitted values. The OpenAPI 3.1 document is available through `app.api.openApiDocument()` after startup.

Route registration occurs before `app.start()`. The API plugin prepares a facade, resource initialization completes, and the listener activates last. During shutdown, inbound requests drain while the outbound agent is still available. Stop the CLI with SIGINT or SIGTERM; it closes the listener and owned agent and flushes Pino logs.

Set another valid port explicitly:

```sh
ARKENIVAJS_PORT=8081 pnpm --filter @arkenivajs/example-hello-http start
pnpm --filter @arkenivajs/example-hello-http test
```

Ports outside 1–65535, malformed environment values and unknown `ARKENIVAJS_*` mappings fail before listening. If the port is occupied, startup reports a safe error and rolls back initialized resources. Select a free port instead of stopping unrelated services. Tests reserve ephemeral ports, execute both routes, check access logs and OpenAPI, run actual curl against the built CLI and verify SIGTERM termination.

`allowPrivateNetwork:true` is used solely for this isolated loopback example. Keep the explicit origin allowlist. Public deployment requires ingress TLS and declared authentication policies; these example routes explicitly use `auth.required:false`. Trace and request identifiers provide correlation and never authorize a tenant. See the [API guide](../../packages/api/README.md) and [outbound client reference](../../packages/http/README.md) for limits and failure semantics.

## Serve the same health route over HTTP and direct HTTPS

The [health application](src/health.ts) registers one public `GET /health`
route using the API and logging plugins. Both transports use the same schema,
handler and OpenAPI document. The plain listener uses the default protocol.
The HTTPS listener loads a certificate and matching private key at startup.
The example binds only to loopback and uses no proxy or external service.

After building the workspace, run the following Bash commands from the
workspace root. Use two free development ports and an installed OpenSSL CLI.
The shell keeps the temporary key outside the repository and removes the
directory on exit. The self-signed certificate is for this local test only.

```bash
(
  set -euo pipefail
  umask 077
  tls_dir=$(mktemp -d)
  trap 'rm -f -- "$tls_dir/cert.pem" "$tls_dir/key.pem" && rmdir -- "$tls_dir"' EXIT
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -sha256 -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem"
  node --input-type=module - "$tls_dir" <<'JS'
import { createHealthApplication } from './examples/hello-http/dist/health.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';

const certificateFile = resolve(process.argv[2], 'cert.pem');
const privateKeyFile = resolve(process.argv[2], 'key.pem');
const host = '127.0.0.1';
for (const http of [
  { host, port: 8080 },
  { protocol: 'https', host, port: 8443, tls: { certificateFile, privateKeyFile } },
]) {
  const app = await createHealthApplication(http);
  try {
    await app.start();
    const url = (http.protocol ?? 'http') + '://' + host + ':' + http.port + '/health';
    const trust = http.tls ? ['--cacert', certificateFile] : [];
    const { stdout } = await promisify(execFile)('curl', [
      '-q', '--noproxy', '*', '--max-time', '5', '-fsS', ...trust, url,
    ]);
    assert.deepEqual(JSON.parse(stdout), { ok: true });
    console.log(url, stdout);
  } finally {
    await app.stop();
  }
}
JS
)
```

Both requests should return HTTP 200 and `{"ok":true}`. Each listener closes
before the next one starts. The automated test uses OS-assigned ports in the
test environment. It also checks client disconnects, rejects an untrusted
certificate and verifies rollback with a mismatched key.

```sh
pnpm --filter @arkenivajs/example-hello-http test
pnpm test:packed:examples --example hello-http
```

If a port is occupied, choose another port after `EK_HTTP_LISTEN`. For
`EK_HTTP_TLS_CERT`, check the file paths, access permissions, validity,
chain order and key pairing. Do not retry with plain HTTP. If a client rejects
the certificate, check the hostname and the configured trust anchor.

For deployment, mount a managed certificate chain and its protected key,
rotate them with a controlled restart and restrict network access to the
intended clients. Configure an authentication policy separately for protected
routes. See the [listener reference](../../packages/api/README.md#application-httphttps-selection)
for mutual TLS, HTTP/2 fallback and shutdown limits.
