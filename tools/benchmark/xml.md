<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native XML interoperability and bounded XSD smoke

Build the workspace and choose a fresh absolute external report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation xml --verify /private/xml-verification
```

Four isolated profiles compare native fast-xml-parser 5.12.1 and saxes 6.0.0 with
actual public XML and standard/detailed SDK instrumentation. Three self-contained
documents exercise mixed-content order, Unicode/entities, leading-zero string
attributes, namespaces, CDATA and comments. Expected trees are checked explicitly;
native and public writers are independently parsed on both paths. Verification
keeps its original direct fork, `measured:false`, null resources and no timing
samples. It requires no native XSD installation and makes no XSD validity claim.

The separate [ordered document comparison](xml-document.md) samples parsing and
serialization with ordinary STANDARD trace sampling. Its result validation does
not require XSD tooling or change this command's isolated XSD measurement scope.

Real smoke requires the existing owned disposable XML fixture, reviewed libxml2
and libxml2-utils version `2.9.14+dfsg-1.3ubuntu3.10`, and the unchanged network
namespace launcher. Installations belong only in the previously approved disposable
VM/CI setup. The benchmark installs nothing and has no parser-only XSD fallback:

```sh
ARKENIVA_XML_DISPOSABLE=1 python3 examples/xml/test/fixtures/run.py -- node tools/benchmark/xml.mjs --smoke /private/xml-smoke
```

The launcher establishes a separate network namespace containing only loopback,
then drops root groups and privileges. The coordinator requires its existing
explicit disposable/namespace markers and verifies actual non-root loopback-only
membership. Safe-env workers inherit the OS namespace and check its captured inode
and actual interfaces; no marker or unrelated environment is forwarded through the
supervisor. Public XSD engine identity, reviewed versions, offline-import graph and
private snapshot gates remain active. `--full` remains unsupported.

Smoke measures only **XSD validation** of the same small fixed UTF-8 invoice in
every profile. It performs 20 excluded warmup callbacks and 100 retained Tinybench
latency samples per profile: 400 measured samples and 80 warmup validations across
four profiles. Every callback awaits real schema validation and checks the exact
validity report, with bounded capture/assertion overhead. Input bytes must remain
unchanged after every callback. Parser/writer behavior remains verified before
timing, including the fixed invoice, but this smoke makes no parser/writer timing
claim. Startup distinguishes an actually valid decimal from a well-formed but
schema-invalid decimal and rejects an unregistered schema ID. XML well-formedness
alone never establishes XSD acceptance.

Both paths use the existing product assets
`examples/xml/test/fixtures/invoice.xsd` and `types.xsd`, with recorded SHA-256 values
from `xml-xsd.mjs`. They are copied only to a private operational directory outside
Git (0700 directory, 0600 files) and removed on success or failure. Their fixed schema
IDs and relative offline include are preserved. No application request chooses
schema paths. Native validation uses the
same reviewed xmllint backend, `--nonet`, `--nocatalogs`, fixed stdin, and finite
prlimit CPU/address-space/data/file/descriptor bounds without a shell. Native
stdout/stderr are drained under a 64-KiB ceiling and never exposed as XML diagnostics.
Its 2-second command deadline awaits actual process close, including on failure.

At most 120 private validation reports, each at most 512 bytes and at most 64 KiB
in total, are retained. Completion independently parses the fixed input with native
SAX/ordered parsing, checks its exact expected semantics, and verifies its validity
again with real native XSD. Every retained validity report must match that independent
known outcome. Reports expose exact callback/validation/check counts, consumed input
bytes, retained report bytes and SHA-256 digests; retained report data is released.
Documents and namespaces never enter SDK payloads or reports. Independent completion
checks remain outside measured latency and inside whole-lifecycle resource accounting.

All four measured profiles use the same process-tree supervisor. Original
measured-window worker CPU/heap/GC/event-loop fields remain intact. Separate
`processTreeResource` includes whole-lifecycle Node bridge/worker CPU, Worker-thread
CPU within its process, and actual waited dpkg/xmllint child CPU. It includes startup,
verification, warmup, measured work, independent fixed-document/report checks, export and physical
cleanup. Python observer and parent/collector resources are excluded. Sampled RSS
sums are non-atomic, may repeat shared pages and miss short-lived peaks; maximum
single-process RSS remains separate. Worker-thread heap allocation is not presented
as an exact per-operation/native-process heap total. Inaccessible/truncated resource
observations or unfinished descendants fail the comparison. The controller
selects a finite 90-second whole-profile deadline for the cold-worker XSD smoke,
within the existing 120-second standard supervision ceiling. It covers startup,
verification, 20 warmups, 100 validations, independent completion checks, export
and physical cleanup. The four-profile integration has a bounded 420-second
outer deadline. Public operation and native command deadlines and the 1-MiB
worker-result limit remain unchanged; this runner allowance establishes no
calibrated latency, throughput or release acceptance.

The public parser retains its full hostile-object, resource, DTD/XXE, namespace,
Worker-thread isolation, timeout, cancellation and lifecycle policies. The fixed
native baseline does not claim equivalent adversarial-input policy. Actual SDK
exports preserve privacy and zero-drop/export-error checks. Standard/detailed force
diagnostic samplingRatio=1, which establishes no normal production budget. Smoke
uses `FUNCTIONAL_PROBE`, `timed:true`, `measured:false` and
`releaseGate:false`; it establishes no calibrated observer cost, matched open-loop load, confidence intervals, release budget, five repetitions,
one-hour soak, production readiness or complete XML/XSD performance acceptance.

The dedicated integration must use the same isolated fixture:

```sh
ARKENIVA_XML_DISPOSABLE=1 python3 examples/xml/test/fixtures/run.py -- node --test tools/benchmark/test/xml-smoke.integration.test.mjs
```

## Checked parser and writer windows

Use an owned disposable VM and a fresh private absolute report directory:

```sh
ARKENIVA_XML_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation xml --sustained-smoke --operation stringify-invoice --rate 5 --batch 1 --output /private/xml-window
```

Select `parse-invoice` or `stringify-invoice` over the existing bounded invoice.
The short functional mode uses one second of warmup and two seconds of steady
work per profile. `--sustained-measure` selects one controlled 60/180-second
trial with the explicit sustained supervision profile and a finite 300-second
worker budget. Rate is an integer from 1 to 20 and batch size must be 1.

Actual parsed trees are compared with the independently defined expected tree.
Serialized documents are bounded and parsed by the existing independent native
SAX/ordered parser **after** the writer's inner operation timer stops. These
checks are explicitly asynchronous; admission remains occupied until they
settle. Their cost appears in complete offered-call timings and process/lifecycle
resources, while inner writer samples exclude that independent parse. At most
one returned document is retained at a time. Completed calls, checked documents,
source bytes and the input tree must reconcile before acceptance.

The original three-document mixed-content, namespace, Unicode/entity, CDATA,
comment and writer interoperability checks still precede the selected window.
Actual standard/detailed SDK sampling is 0.1/1, without document or namespace
payloads. Private phase and lifecycle checkpoints stay `UNVERIFIED` before
acceptance; all owned processes must retire and resource reads remain checked.

These parser/writer scenarios configure no XSD backend and make no XSD timing
claim. Original XSD smoke retains its separately owned offline schema catalog,
non-root network namespace requirement, backend checks and resource limits.
Worker measurement and complete supervised lifecycle resource windows remain
distinct. Fixed-invoice observations do not establish large-document capacity,
full-policy equivalence, calibrated overhead, repeated variance or release
acceptance; five-repeat campaigns and a one-hour soak remain separate work.

## Shared-runner functional rate

The checked parser/writer integration tests keep five offers per second by
default. Automatic shared-runner CI explicitly sets
`ARKENIVA_XML_WINDOW_TEST_RATE=1` for a functional probe. The test selector accepts
only the canonical strings `1` and `5`, without coercion, before allocating
reports. Callback, document and independent serialized-parse counts reconcile
with the declared rate. Every selected offer must still complete and validate;
drops, errors, incomplete validation and unretired processes reject the result.

This test-only selection leaves direct CLI rates, measurement modes, parser and
writer behavior, deadlines and strict completion gates unchanged. CI retains
bounded phase, worker-failure and final JSON observations for 14 days on success
or failure. A one-offer functional pass does not qualify a rejected five-offer
trial as successful or establish calibrated capacity or release acceptance.

## Separate coordinator observations

Timed XSD smoke and checked parser/writer windows also retain a separate
`coordinatorResource` observation per profile. Its complete parent-side profile
lifecycle includes collector, orchestration and observer JavaScript work, with
CPU, event-loop and GC observations and 50 ms sampled RSS/heap peaks. It excludes
workers, native XML children, the Python process-tree observer and external
processes. Schema preparation and final cross-profile checks are outside this
boundary. Keep these records separate from worker and process-tree observations;
do not sum overlapping scopes, treat sampled memory as exhaustive peaks or
attribute aggregate coordinator work to individual documents or tenants.
Untimed verification keeps its existing report shape without the added field.

`ARKENIVA_XML_VERIFY_TEST_DIRECTORY` and `ARKENIVA_XML_SMOKE_TEST_DIRECTORY`
can retain bounded disposable verification and XSD-smoke test evidence in fresh
absolute directories outside the source tree. The tests create them privately;
owned schema/IPC snapshots must still be physically removed. Default temporary
evidence is removed as before. Real offline XSD decisions, independent parse and
validation-report checks, namespace isolation, privacy and child retirement
remain mandatory. Default five-offer and explicit one-offer functional windows,
iteration counts, operation deadlines and checked-window profile deadlines
remain unchanged. The separate XSD-smoke runner allowance is declared above.
These observations establish no calibrated capacity, full-policy overhead or
release acceptance.
