<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Verified LDAPS protocol comparison

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate includes the collector, orchestration and
observer overhead from before worker launch through physical worker retirement
and supervised lifecycle checkpointing. It excludes child processes, the
Python supervisor, external OpenLDAP, comparison completion checks and final
report writing. Worker and process-tree resource fields retain their scopes;
verification reports retain their original shape without coordinator fields.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or treat whole-profile
observations as per-operation, per-tenant or measured worker-window costs.

Build the workspace and use the private metadata emitted by the owned
[OpenLDAP fixture](../../packages/security-ldap/test/fixtures/prepare.py):

```sh
ARKENIVA_LDAP_FIXTURE=/private/ldap/runtime.json \
  pnpm --filter @arkenivajs/benchmark-foundation ldap --verify /private/ldap-verification
```

The fixture uses its owned loopback LDAPS endpoint on port 16389; its healthy
wrong-SAN endpoint on 16390 must reject verification. No host trust-store change
is made. Only private fixture metadata is read; passwords enter child IPC, never
child environment or arguments. Four isolated profiles use direct `ldapts`, the
public LDAP plugin, and actual standard/detailed SDK instrumentation.

Each profile performs a real service bind, projected user lookup, absent-user
and literal filter-injection lookups, then successful and incorrect-password
user binds. Equality filter values are bound through native BER objects. Fresh
service and user connections are never pooled together. Reports and exports
exclude usernames, DNs, passwords, endpoints and trust material.

The valid-corpus baseline uses the same SDK, CA/hostname checks and fresh-client
pattern. Additional framework work includes secret capture, native child process
isolation, IPC, bounded projections, admission and lifecycle. This comparison
does not establish equivalence of every hostile-input policy.

`--verify` remains nonmeasured, with null resource observations and
`releaseGate: false`; it does not start the supervisor.

## Short supervised LDAPS search comparison

Measurements run only inside the owned disposable QEMU fixture. Use the current
private metadata and require the explicit smoke marker before metadata access
or evidence creation:

```sh
ARKENIVA_LDAP_BENCHMARK_DISPOSABLE=1 \
ARKENIVA_LDAP_FIXTURE=/private/ldap/runtime.json \
  pnpm --filter @arkenivajs/benchmark-foundation ldap --smoke /private/ldap-smoke
```

The controller opts into `superviseProcessTree:true` for all four measured
profiles. There is no fallback to worker-only CPU/RSS accounting. Missing Linux
supervision facilities, incomplete descendant discovery/RSS access or unfinished
owned processes refuse acceptance. The [supervised comparison](supervised-comparison.md)
retains fixed limits, protected IPC, ownership-scoped cleanup and normal
non-supervised defaults for other callers. The CA PEM is explicit fixture data:
native `ldapts` receives `tlsOptions.ca`, and the framework's private secret
provider supplies the same CA to its native worker. No ambient trust variable,
`NODE_EXTRA_CA_CERTS`, host trust-store edit or insecure TLS override is used.

Each profile runs one sequential `verified-service-bind-and-user-search`
scenario with 20 warmup callbacks followed by 100 actual retained Tinybench
latency samples. Each callback performs a fresh authenticated service bind and
literal user lookup, and awaits native unbind/physical completion. The returned
DN, UID and exact uid/cn projection must match the private result obtained by the
initial independent native lookup. At most one callback is active; no result
cache is measured. After sampling, one fresh independent native LDAPS readback
must match that entry again. It remains outside the latency samples. Completion
requires exact actual started/successful callback counts equal to the raw sample
count plus warmup, one independent readback and zero active callbacks. These are
application callback counts, not invented directory wire/request counters.
Private entries, DNs, username, passwords, endpoints and CA data never enter
reports or SDK exports. Initial absent-user, filter-injection, incorrect-password
and wrong-hostname certificate cases remain intact.

`resource` retains measured-window worker-only CPU/RSS, GC and event-loop fields.
Separate `processTreeResource` observations have
`scope: whole-supervised-lifecycle`: user/system CPU includes the Node bridge,
comparison worker and every waited native descendant across startup,
verification, warmup, measurement, export, cleanup and exit. These lifecycle CPU
values must never be substituted for measured-window CPU/request numbers.
The Python observer, parent collector and external OpenLDAP server are excluded.
All profiles must have `allChildrenWaited: true`, zero remaining owned processes,
accessible descendant discovery/RSS reads, no truncated traversal and positive
bounded sampling rounds. Vanished short-lived reads and actual maximum sampling
gaps remain explicitly reported.

Sampled summed RSS is non-atomic, can miss brief peaks and counts shared resident
pages separately in every process; it is not PSS or unique physical RAM.
Largest single-process RSS remains a distinct Linux observation. All profiles
use the same resource method. The 256 MiB comparison-worker old-space ceiling,
64 MiB native-worker old-space ceiling and all operation timeouts remain unchanged.
The controller selects a finite 90-second whole-profile deadline for the cold-process
smoke, within the existing 120-second standard supervision ceiling. It covers
startup, verification, 20 warmups, 100 measured searches and physical cleanup.
The four-profile integration has a bounded 420-second outer deadline. This
functional runner budget does not change public connection/operation deadlines,
checked-window duration or calibrated performance acceptance. STANDARD and DETAILED both use the
shared helper's diagnostic trace sampling ratio 1; STANDARD here does not
represent normal production sampling.

This fixed valid-corpus comparison does not establish complete policy-equivalent
wrapper overhead, server CPU/RAM cost, stable throughput, confidence intervals,
calibrated budgets or release acceptance. Group traversal, streamed search,
STARTTLS, Microsoft AD staging, normative long warmup/steady trials, five paired
repetitions and one-hour soak remain separate and deferred. The dedicated real
smoke integration case requires the explicit marker; ordinary unit checks make
no LDAP connection or performance measurement.

## Checked LDAPS offer windows

The disposable runner also supports `--sustained-smoke` and
`--sustained-measure`. Select `--operation verified-service-bind-and-user-search`,
a canonical integer `--rate`, `--batch 1` and a fresh absolute external `--output`
directory. The existing `ARKENIVA_LDAP_FIXTURE` private metadata and
`ARKENIVA_LDAP_BENCHMARK_DISPOSABLE=1` are required. Functional windows use one
warmup second and two steady seconds; controlled windows use 60 warmup seconds
and 180 steady seconds per profile.

Every offer reuses the existing actual verified LDAPS service bind and projected
user search. Both callback and outer validator check the result. At most one
callback is active, with a finite limit of 4800 calls and no growing result list.
The original ping, absent-user, escaped-filter injection and accepted/rejected
credential controls remain untimed. A separate final native LDAPS readback must
match the original private projection; failure refuses completion. Projections
are released after completion and on failure cleanup. Existing five-second
operation and connection deadlines, explicit CA validation and fresh-client SDK
unbind behavior remain unchanged.

Checked reports require full supervised worker/descendant observations and
physical process retirement before final report creation. A short five-offer-per-
second probe validates 60 callbacks and four independent final readbacks across
four profiles. STANDARD and DETAILED use trace sampling ratios 0.1 and 1; legacy
smoke keeps its diagnostic ratio and exact 100/20 sample counts.

OpenLDAP server resources remain outside the supervised client tree. This
synthetic directory corpus does not establish policy-equivalent overhead,
group/streamed-search performance, STARTTLS, Active Directory staging,
calibrated capacity, repeated trials or one-hour soak acceptance. Directory
identities, passwords, projections and CA/endpoint material remain excluded from
reports and SDK exports.

## Explicit functional window load

`ARKENIVA_LDAP_WINDOW_TEST_RATE=1` selects a bounded shared-runner functional
probe. The unset/default value and explicit `5` keep five offers per second.
Other strings and coerced values are rejected. The selected rate is passed
unchanged to the checked CLI and every phase/count assertion. No result or
failed offer is omitted or converted into a successful sample.

Both profiles exercise actual verified LDAPS binds, exact projected searches,
independent readback, runtime identity checks, SDK privacy and physical process
retirement. A one-offer functional pass does not qualify five-offer capacity.
Keep rejected higher-load trials and use separately declared, calibrated loads
for performance comparisons and release acceptance.

CI explicitly selects the one-offer functional window and creates its private
evidence directory outside the checkout with mode 0700. Pinned artifact upload
retains completed or failed numeric JSON observations for fourteen days and
rejects missing evidence. Failed checkpoints remain `UNVERIFIED`; retention does
not convert a failed offer or an incomplete profile into passing evidence.

For the fixed two-level cyclic directory traversal, use the
[nested group comparison](ldap-groups.md). It retains real verified LDAPS binds,
bounded pages, group-set checks and an independent final readback. The user-search
and credential scopes above remain unchanged.
