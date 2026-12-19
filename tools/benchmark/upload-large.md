<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Large multipart streaming probe

Use a built workspace and a fresh absolute directory outside the repository:

```sh
ARKENIVA_UPLOAD_BENCHMARK_DISPOSABLE=1 node tools/benchmark/upload-large.mjs --smoke 1048576 /private/upload-large-smoke
```

The required decimal file size is from 65,537 through 1,073,741,824 bytes. Invalid
sizes, an absent disposable-environment flag and an existing or in-repository
output directory are refused. No default size or full campaign is implicit.

Four fresh supervised processes exercise native Fastify/multipart and the public
upload/API route with FRAMEWORK, STANDARD and DETAILED telemetry profiles. Each
profile first performs the existing two small protocol-verification transfers,
then ten sequential measured transfers without warmup. Each measured transfer
contains the requested main-file size, one UTF8 field and an empty second file.
The source repeats a bounded pattern block instead of constructing a complete
file buffer; independently consumed SHA256 digests and byte counts must match.
Both adapters use finite request/file/field/part limits sized for the same valid
corpus. These probe-specific limits do not change the original upload comparison.

The application sink has a 4,096-byte high-water mark and deliberately cooperative
asynchronous completion. Reports retain actual backpressure waits, observed
source/client/sink queue maxima, first-file and first-response byte timing, and
physical source, HTTP connection and sink closure. Ten measured callbacks include
digest validation and retirement; the initial small verification transfers are
outside these callback samples. Framework body observations must reconcile with
actual emitted HTTP body bytes; the native equivalent is unavailable, not zero.

Measured-window CPU, sampled heap/RSS and bounded GC-delivery observations use the
shared worker. Separate process-tree observations include startup, verification,
measurement, export and cleanup, and exclude the Python observer, parent collector
and external servers. Inaccessible resource observations, unretired descendants,
SDK drops/export failures or private payload/field leakage fail the probe. A
120-second deadline applies independently to each profile; failure does not imply
that a larger size should be retried automatically.

This is a bounded streaming and sampled-memory probe with `releaseGate: false`.
It does not establish exact peak heap, opaque parser/kernel buffer bounds, a
calibrated memory budget, 60/180-second sustained results, statistical confidence,
five repeated campaigns or a one-hour soak. A 1 MiB success does not establish
1 GiB behavior. The explicitly public owned route does not test authentication,
production storage or durability. The native valid-corpus baseline omits framework
HTTP-body, metadata, admission and lifecycle policy; complete rejection-policy
equivalence is not claimed. STANDARD/DETAILED use diagnostic sampling ratio one.

All profiles eagerly import the same framework adapter modules before choosing
their server implementation. BASELINE memory therefore includes that shared
module preload; it does not describe a process containing only upstream modules.
The streamed expected-digest prepass runs before the worker measurement window
and remains included in the separate whole-process lifecycle observations.

Accept evidence only after the command exits successfully and its final source
digest comparison passes. The shared runner writes its report before this final
check, so a failed invocation can leave an unaccepted report. Controlled runs
also require unchanged source and dependency snapshots before and after execution.

Each profile also retains the separate coordinator aggregate described in the
[multipart comparison](upload.md). It includes the loopback telemetry collector
and worker lifecycle coordination, excluding the worker, Python and external
processes. Its CPU, sampled RSS/heap, event-loop and GC observations do not replace
or combine with the worker/process-tree scopes. Test evidence may be retained
with the same private `ARKENIVA_UPLOAD_SMOKE_TEST_DIRECTORY` option. File sizes,
streaming bounds, profile deadlines and the final source-integrity check remain
unchanged.
