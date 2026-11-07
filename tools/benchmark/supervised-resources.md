<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Supervised Linux benchmark resource observations

`runSupervisedWorker(workerFile, input, options)` is an internal benchmark helper.
The comparison controller can opt into it for measured `--smoke` profiles through
the captured `superviseProcessTree:true` flag, as described in
[the comparison integration](./supervised-comparison.md). Individual adapters must
explicitly enable it, and every `--verify` keeps its original direct fork. This is
benchmark tooling, with no change to framework runtime APIs.
The caller supplies a trusted absolute worker file or file URL. The worker receives
one input through native Node advanced IPC, sends one result message, and must exit
successfully. Input/result values may include Buffer and bigint. Opaque V8 payloads
travel only through pipes; fixture values never enter argv, environment or errors.
Worker stdout/stderr are discarded, and supervisor errors use fixed diagnostics.

The helper checks Linux, readable `/proc` data, Python `wait4`, pidfds and subreaper
support before spawning the worker. No package installation, privileged operation,
cgroup configuration or process-name cleanup is performed. Unsupported facilities
fail explicitly. Limits bound timeout, cleanup grace, sampling interval, serialized
messages, protocol output, 64 active process identities, 4,096 total observed
identities and sampling rounds. Departed pidfds are closed so sequential native
operations do not consume active slots indefinitely. Oversized input
or output is rejected rather than truncated. Cancellation and timeout wait for
physical retirement before returning an error with completed resource observations.

The Python supervisor owns a new Node session containing a Node bridge, the actual
worker and its native descendants. Node-to-Node IPC remains unchanged; Python never
acts as a Node IPC peer. The supervisor captures same-user parent/start-time lineage,
discovers only supervisor/owned task-child lists, without scanning unrelated
processes. It pins descendants with pidfds, signals only its owned group/descendants,
adopts orphans and reaps every child. Tests include a legitimate detached descendant
and a separate sentinel that must remain alive. This covers the tested controlled
process model, not arbitrary hostile daemonization, UID/namespace changes or every
possible escape from process ownership. Startup and root inspection remain inside
cleanup protection. Bounded stdin transfer uses selectable nonblocking writes, so
a bridge that never reads its input cannot disable timeout or abort handling.

`resource.scope` is `whole-supervised-lifecycle`: CPU includes Node bridge/worker
startup, verification, warmup, measurement, export, cleanup and exit. Summed `wait4`
user/system seconds include descendants waited by their ancestor; no sampled child
CPU is added again. Python observer CPU and external servers are excluded. These
values must remain separate from existing measured-window CPU fields.

`sampledSummedRssPeakBytes` sums owned processes' `smaps_rollup` RSS observations.
It is sampled and non-atomic, can miss brief peaks, and counts shared resident pages
in each process. It is neither PSS nor unique physical RAM. In contrast,
`rssReadQuality` separately counts inaccessible and vanished observations; access
denials make `allObservedReadsAccessible:false`. Partial-access observations cannot
establish complete RSS coverage or release acceptance. A privileged observer may
still read a nondumpable synthetic child; the negative control inspects that actual
capability instead of claiming that access was denied.
`largestSingleProcessRssBytes` retains the Linux `wait4` maximum single-process RSS;
it is not a process-tree sum. Sampling overhead can perturb workloads, and actual
maximum sampling gaps are reported. Every comparison profile must use the same
method before drawing relative conclusions. This helper alone establishes no
native-policy equivalence, resource parity, release budget or production readiness.

The default timeout remains 30 seconds and ordinary callers admit at most
120 seconds. An explicit `profile:'sustained'` admits up to 300 seconds, preserving
all retirement and message limits. Sampling still admits at most 10000 rounds;
50ms is suitable for a complete 60-second warmup plus 180-second steady profile.
A longer deadline without a sufficient sampling interval is refused.

`trustAnchorFile` is an optional operator-selected absolute CA PEM path for
supervised fixture clients whose public transport has no per-client trust
option. With no option, child environment isolation remains unchanged. Admission
requires a regular non-symlink file of at most 65536 bytes and one to eight actual CA
certificates. Full-width initial/opened descriptor identity and nanosecond
stability are checked; bounded reads include one sentinel byte so concurrent
growth cannot allocate an unbounded buffer. Only a private captured copy reaches
Python, which independently rechecks identity/hash and copies its bytes into a
sealed anonymous Linux descriptor. A child cannot modify or substitute that
trust material. Python keeps the descriptor open until physical retirement; the
Node bridge accepts only the actual supervisor-parent FD path and passes only
that `NODE_EXTRA_CA_CERTS` value. No arbitrary environment, `NODE_OPTIONS`, TLS
bypass or request-derived trust override is accepted. Captured files are removed
on success, timeout, abort and failure. Unsupported sealing fails closed.

References: [Python wait4](https://docs.python.org/3/library/os.html#os.wait4),
[Linux resource accounting](https://man7.org/linux/man-pages/man2/getrusage.2.html),
[Linux subreapers](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html),
[proc filesystem](https://www.kernel.org/doc/html/latest/filesystems/proc.html) and
[Node child-process IPC](https://nodejs.org/api/child_process.html#optionsstdio).
