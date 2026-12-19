<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native SMTP functional comparison

Build the workspace and choose a fresh absolute directory outside Git:

```sh
pnpm --filter @arkenivajs/benchmark-foundation mail --verify /private/mail-verification
```

Four isolated profiles perform actual transport verification and two messages
each through Nodemailer 10.2.1 and the public mail plugin. An ephemeral loopback
SMTP server requires STARTTLS and random disposable credentials. It independently
parses every received MIME message and verifies its text, filename and exact
streamed binary attachment. The protocol report requires eight accepted messages,
48 attachment bytes and authenticated TLS sessions. Acceptance is not delivery.

OpenSSL creates an ephemeral private certificate outside Git. Only the four
worker processes receive its path through Node startup trust configuration.
No system trust or parent environment changes occur. The server, private key,
certificate and directory are removed on success or failure. No mail is forwarded.
The fixture and native baseline use the already pinned smtp-server 3.21.1 and
mailparser 3.12.4. OpenSSL must be available for this local verification.

`--verify` keeps `measured: false`, null resources, no timing samples and
`releaseGate: false`. Actual standard/detailed exports must contain no
credentials, recipient addresses, message text or attachment filename.

## Short SMTP submission comparison

Run measurements only inside the owned disposable QEMU runner:

```sh
ARKENIVA_MAIL_BENCHMARK_DISPOSABLE=1 \
  pnpm --filter @arkenivajs/benchmark-foundation mail --smoke /private/mail-smoke
```

The explicit marker is required before certificate, fixture or report creation.
Unsupported full campaigns are rejected. The same four isolated profiles each
run one `smtp-accepted-streamed-attachment` scenario: 20 warmup callbacks and
100 actual retained Tinybench latency samples. Every callback creates a fresh
single-pass stream containing the same six binary bytes and waits for the real
SMTP acceptance response. At most one callback is active. Both native and
framework clients retain their identical one-connection pool, 100-message pool
recycling limit and zero requeues. Counts do not assume that one socket can
carry the entire workload without recycling.

The independent parent SMTP server verifies STARTTLS and authentication, exact
SMTP envelope sender/recipient, MIME sender/recipient, subject, text with only
the MIME terminal line ending normalized, filename and binary attachment. It
accepts only after MIME verification. Every captured Message-ID must be unique.
The worker keeps at most 128 private receipt IDs and the parent at most 512;
individual IDs never appear in evidence. Each worker computes an aggregate
SHA256 integrity digest over its ordered private IDs. The parent partitions its
independently captured private IDs by actual per-profile receipt counts and
checks the digests. This is a private benchmark integrity proof, never a
telemetry attribute, message identifier or delivery acknowledgment.

Actual callback counts must equal retained measured samples plus warmup. Parent
capture totals for accepted messages, envelope recipients, MIME recipients and
attachment bytes must match actual worker receipts, including the initial
verification corpus outside the samples. A normal four-profile smoke captures
488 messages and 2928 binary attachment bytes: 400 measured submissions,
80 warmup submissions and eight initial verification messages. These are
checked observations derived from callbacks and receipts, not fabricated timing
or delivery results.

Storage is bounded to 64 KiB per MIME body, four live SMTP clients/parser jobs,
512 parent IDs and 128 worker IDs. Raw MIME and IDs stay private and are removed
on cleanup. The parent waits for zero live sessions and parser work, equal
opened/closed connection counts and no failed MIME validation before writing
protocol evidence. The fixture is nonforwarding and is removed on success or
failure. Existing untrusted-root and authentication/privacy checks are retained.
The new measured integration case runs only with the explicit smoke marker;
CPU-only helper/refusal tests contain no SMTP connection or measurement.

Latency includes actual SMTP acceptance after the external server's MIME
validation. Nodemailer and framework MIME/attachment work run in the measured
client process; there is no hidden native worker child. CPU/RSS, heap, GC and
event-loop observations cover that client process during warmup and sampling.
They exclude the parent SMTP server, external MIME parser, server socket costs
and certificate setup. The shared helper retains its 256 MiB worker old-space
limit, 30-second per-profile deadline and bounded collector. STANDARD and
DETAILED both explicitly use diagnostic trace sampling ratio 1; STANDARD does
not represent normal production sampling.

Timed smoke and checked windows also record a separate `coordinatorResource`.
Its per-profile lifecycle window includes the loopback telemetry collector and
the coordinator-hosted SMTP server, TLS handling and MIME validation while that
worker is active. Certificate/fixture construction before the profiles, final
cross-profile protocol verification and server cleanup remain outside the window.
Worker processes, native descendants and the Python supervisor are excluded.
CPU, 50 ms sampled RSS/heap, event-loop utilization/delay and GC retain their
aggregate process scope; short memory peaks may be missed. Do not sum RSS scopes
or interpret them as per-message or per-tenant allocations. `--verify` retains its
original nonmeasured shape without coordinator observations.

`ARKENIVA_MAIL_SMOKE_TEST_DIRECTORY` may select a fresh private absolute external
directory to retain the actual smoke report and numeric protocol observations.
Assertion failures still fail the test and cannot create verified results.

SMTP acceptance is not recipient delivery or exactly-once submission. The bare
Nodemailer baseline still omits framework sender, byte, attachment, template and
secret-rotation policies, so this fixed valid-corpus comparison cannot establish
policy-equivalent overhead or production SMTP throughput. No complete
client/server pipeline resource cost, calibrated budget, confidence interval,
provider latency, durable recipient delivery, five paired repetitions or
one-hour soak is claimed. Normative long warmup/steady campaigns and the deferred
repeat/soak work remain separate.

## Checked fixed-offer SMTP windows

Use a fresh external absolute report directory and an explicitly disposable
runner. This path reuses Nodemailer, the public mail capability, the owned
STARTTLS fixture and its independent MIME parser.

```sh
ARKENIVA_MAIL_BENCHMARK_DISPOSABLE=1 node tools/benchmark/mail.mjs \
  --sustained-smoke --operation smtp-accepted-streamed-attachment \
  --rate 5 --batch 1 --output /absolute/external/mail-window-probe

ARKENIVA_MAIL_BENCHMARK_DISPOSABLE=1 node tools/benchmark/mail.mjs \
  --sustained-measure --operation smtp-accepted-streamed-attachment \
  --rate 5 --batch 1 --output /absolute/external/mail-window-trial
```

The functional probe uses one second of warmup and two seconds of steady
work. A single controlled trial uses 60 and 180 seconds, respectively, for
each isolated profile. Rates are integers from 1 to 20; batch size is one.
Every callback creates a new single-pass attachment, awaits actual SMTP
acceptance and checks the returned recipients, outcome and receipt metadata.
The server validates the envelope, MIME content and exact attachment bytes
before accepting the submission. STANDARD/DETAILED trace sampling is .1/1.

Fixed-capacity binary SHA-256 receipt hashes reject duplicates without
retaining raw private identifiers. Ordered receipt digests reconcile each
client profile with the independent server capture. Hash buffers are erased
on completion or cleanup. Callback, receipt, attachment and connection
counts must reconcile, and server sessions/parser tasks must retire before
the final report can be written. Legacy verification and smoke modes retain
their existing limits, raw samples and diagnostic sampling.

Latency includes fresh attachment preparation, SMTP waits and validation.
Worker and supervised lifecycle resources exclude the parent SMTP server
and MIME parser. SMTP acceptance does not establish recipient delivery.
The supervisor captures the explicitly selected test CA as immutable bounded
certificate-only data and forwards it through the existing isolated trust
mechanism. It does not inherit arbitrary trust settings or disable TLS
verification. Invalid and untrusted roots remain rejected.

These reports do not establish complete policy or resource equivalence,
calibrated capacity, repeated campaigns, soak acceptance or release readiness.
