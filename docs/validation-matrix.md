# Executed Windows validation matrix

## v0.1.0.5 on 2026-12-13 KST

Executed on Windows 10.0.26300 with Node 24.21.0, Rust 1.96.0, MSVC
19.44.35229, Windows SDK 10.0.26100.0 and CMake 3.30.2. The CMake version
differs from the reproduction baseline in `toolchain.json`.

| Check | Observed result |
|---|---|
| Native build and CTest | x64 Debug 26/26, Win32 Debug 26/26, x64 Release 26/26 |
| Typed ABI evidence | Six APIs verified on both Debug architectures. The runtime support manifest was regenerated from these runs. |
| `npm run verify` | Passed, including 32 UI unit tests and the 200,000-row ingest validator |
| Desktop Rust tests | 6/6 using the locked Tauri manifest |
| Backend Rust tests | 21/21 using the extracted x64 Release helper for both integration cases, with the crate and fixtures copied to an isolated build directory |
| x64 desktop interaction | Release Tauri UI with Debug native tools, default preview 250 events and arguments-only 260 events. Both ran with stack capture off. |
| Folder replay | Simulated folder picker with the real x64 Release helper. A valid session loaded and canceled or invalid selections preserved the window. |
| Large session | All 12,000 events indexed from 12 chunks, 742 retained under the byte limit. Selected-event replay and corrupt-tail rejection passed. |
| Storage and identity | 282 Zstandard interoperability cases, record identity and lossless export passed. Session readiness passed for retained, streaming and failed launches. |
| Native input and arithmetic | 2,544 JSON comparisons, 228 session cases, 6,331 QPC comparisons, 97 detail options and 24 stack options passed |
| Decoder and daemon checks | Generated decoder smoke passed on both Debug architectures. Recovery plan, apply and persistent daemon smokes passed on x64 Debug. |
| Packaging | Windows PowerShell 5.1 and PowerShell 7.7 passed the release fixture. The ZIP contained 33 x64 PE files matching the build outputs. The isolated source package provenance check passed with Python 3.12. |

The desktop interaction runs exercised filtering, stopping and JSONL export.
The native folder picker itself was not automated. Neither the Win32 Release
runtime nor additional Windows builds were tested for this release.

## September 2026 baseline

Observed on 2026-09-20 and 2026-09-21, Windows 10.0.26200, with the compiler/SDK versions in
`toolchain.json`. Rows describe executed checks, not certification of every
Windows 10/11 release or every API input.

| Component | x64 Debug | x86 Debug | x64 Release | x86 Release |
|---|---|---|---|---|
| Native compile/link | passed | passed | prior build passed | prior build passed |
| Native CTest | 26/26 passed | 26/26 passed | prior 23/23 passed | prior 17 passed, 6 not started |
| Desktop compile/link | prior test executable passed | prior test executable passed | application passed | application passed |
| Desktop security tests | prior 3/3 passed | prior 3/3 passed | 6/6 passed | 6/6 passed |
| Desktop attach/filter/stop/export and Job resources | native tools used | native tools used | passed with Debug native tools | passed with Debug native tools |
| Desktop PE hardening | passed | passed | passed | passed |
| Rust backend with real helper | prior 18/18 passed | prior 18/18 passed | 21/21 with Debug helper | 21/21 with Debug helper; Release helper remains blocked |
| All-supported sample live/replay | prior 376 events, 16 errors; five detail/stack configurations | prior 376 events, 16 errors; five detail/stack configurations | prior 376 events, 16 errors | blocked before launch |
| Standalone native stack component | passed | passed | passed | passed |
| Comparative six-API corpus | prior 50 runs passed | prior 50 runs passed | not run | not run |
| Native capture-detail/stack costs | prior 60 runs passed | prior 60 runs passed | not run | not run |
| Sustained overload, original/observed | 5 s and 15 s passed | 5 s and 15 s passed | default 5 s CTest passed | blocked before launch |
| Clean source ZIP native reconstruction | prior 24/24 passed | prior 24/24 passed | not run | not run |

The preceding Debug comparison uses ten fresh-process repetitions of each of five modes.
Each run has 450 expected calls, with zero missing, unexpected or reordered
events and matching outputs/errors. Frida CModule has lower median call latency
and target RSS than KNMon on this corpus. This evidence does not support a World
No.1 or lowest-overhead claim.

The separate [native capture-profile matrix](native-profile-costs.md) executes
ten repetitions of original, metadata, arguments, preview, metadata+32 frames
and preview+32 frames on each architecture. All 120 runs preserve the 450-call
oracle, and all 45,000 monitored records pass capture, saved-stream and replay
checks with zero loss. This establishes the native caller portion only;
`capture_profile_costs` remains unverified for collector, desktop and UI costs.

The [desktop polling change](desktop-control-polling.md) passes 14 deterministic
polling, terminal-tail and WOW64 regressions, the full UI validator suite, both
Release desktop builds/security suites, and real attach/filter/stop/export on
both architectures. Those UI runs exported 250/230 events, retained native
record totals through terminal draining and left both targets alive after stop.

The [stack capture implementation](stack-observation.md) collects optional
raw post-call addresses, with capture disabled by default and a maximum of 32
frames. Both native Debug suites pass 24/24, with 2,404 native/Node JSON cases,
196 session cases and 24 stack-option cases per architecture. Actual Off, 8 and
32-frame samples each preserve all 376 events, including one resolved API-set
host, through capture, UI conversion and saved replay. The six-API typed proof
executes with capture both disabled and enabled. The standalone stack component
also passes in optimized Release on both architectures, including actual caller
addresses, recursion, 4,000 concurrent captures and injected fault controls.
That component test does not clear the separate full native Release gate.

The common 92-case observation corpus exercises native, Rust, Node, UI and both
published event schemas. Contract revalidation accepts 2,256 actual trace events
and 2,256 agent API events across the six captures. Frontend checks include four
stack/command/schema regressions and the 200,000-row worker/count regression.
Adversarial review corrected interpretation of opaque target arguments as helper
options, stale published schema constraints, a twice-run ABI fixture resetting
call IDs, and a 52px UI select that clipped the requested limit. Failed attempts
and their raw logs remain distinct from the final evidence. The previous hook
metadata/provenance and ingestion/trimming corrections remain covered. These
counts describe the preceding stack stage. Full
native Release results in the table predate these native changes.

The current [capture detail implementation](capture-detail.md) adds real
metadata, arguments and preview policies with transport ABI 10 and attach ABI 6.
Both Debug suites pass 24/24, including controlled-original tests that require
zero, one and two observation reads respectively for file I/O. Each architecture
also passes 2,435 native/Node JSON cases, 227 session cases, 97 actual detail-option
cases and the existing 24 stack-option cases. Five real capture/replay settings
pass per architecture: metadata/arguments/preview with stacks Off, metadata with
eight frames, and preview with 32 frames. Each contains 376 events from 308 API
names, 16 classified errors and one resolved API-set host. Frontend checks now
execute 21 named regressions plus the 200,000-row worker/count check.

Review reproduced option-like target operands being parsed as helper flags and
four RPC string duplicates violating the arguments-mode preview contract. The
parser now respects valued-option boundaries. RPC strings remain decoded in
arguments while their duplicate top-level preview is omitted. Corrected runs
passed the complete targeted matrix; the failed captures and replay logs remain.
An actual arguments-mode export then reproduced 48 false decode-failure warnings
for intentionally uncaptured data. Highlights, issue groups, thread totals and
timeline buckets now exclude `not_captured` from failure counts while preserving
status queries and actual decoder/API errors. The same 48 events produce zero
false failures after the correction. The desktop consumer also checks the final
displayed warning count against exported events.

After the failure-state correction in `4e5a9df`, both native Release builds
completed again. x64 executed all 23 CTests. x86 passed 17; six cases could not
start. Defender recorded these x86 Release detections on 2026-09-20:

| Artifact | Detection time (Asia/Seoul) | Result |
|---|---|---|
| `knmon-runtime-support-test.exe` | 21:22:13 | runtime-support test not started |
| `knmon-sustained-capture-test.exe` | 21:22:23 | sustained-capture test not started |
| `knmon-capture-semantics-test.exe` | 21:22:23 | four capture tests not started |
| `knmon-native-helper.exe` | 21:26:19 | file hashing failed before the Release backend test process launched |

The recorded threat ID is 2147959533 and Defender reports successful actions;
the four files are absent afterward. The initial detections at 16:27-16:28 are
retained separately. No exclusion, policy change or renaming workaround was applied.
The x86 Release runtime gate remains incomplete. A successful desktop build
does not clear the separate native-helper gate.

At that stage, the CTest XML consumer accepted the x64 report and rejected the
actual x86 report as failed or unexecuted. The x64 Release backend additionally ran
all 18 tests against the Release helper, with matching native binary hashes
before and after execution. These direct probes retain commands and raw logs;
they are not a complete source-bound, two-architecture Release evidence pack.
The integrated native Release gate therefore remains `not_verified`.

Desktop Release builds were executed through `Build.ps1 -Release -SkipNative`
and `Build.ps1 -Release -Win32 -SkipNative`; native Release builds were executed
separately with CMake. The desktop release security tests used `cargo test
--release --locked --features tauri/custom-protocol` with each explicit target.
This validates the bundled-protocol build configuration, CFG policy and command
authority/navigation checks; it is not an end-to-end WebView interaction test.
After the URLPattern backport, both Release suites execute six tests, adding
Unicode identifier, URL component and remote-fixture authority regressions.
The Debug desktop entries describe the earlier three-test dependency baseline;
they are not a validation of the new backport.
The final desktop capture-detail matrix exports these native event totals:

| Detail | Stack limit | x64 | x86 |
|---|---:|---:|---:|
| preview | Off | 260 | 240 |
| arguments | Off | 250 | 250 |
| metadata | Off | 250 | 240 |
| metadata | 32 | 240 | 250 |

All retain exact terminal totals with no recorded loss, leave the targets alive
after stop, and close normally with all owned Jobs drained. Each run retains
200-208 process-tree samples; the largest sampling gap is 344 ms. Parameters
captions, argument rows, final decode-warning counts, Call Stack addresses,
provenance and hook context agree with the exported events. Both controls fit
their requested labels and remain locked during capture. Desktop consumers
reject 73 Off-mode and 81 enabled-mode mutations and pass three positive groups
each; backend controls reject 45. An earlier detail-mode attempt recorded idle
before startup enumeration finished and failed its readiness check. Its evidence
is retained; the final driver waits for the actual controls to become ready.

The [Release backend suite](backend-release-evidence.md) now includes the actual
failed-target path. Missing the target's dynamic probe DLL previously left a
failed capture in `stopping_agent`, causing the backend to wait until its test
deadline. Native launch/attach finalization and backend result validation now
preserve a terminal failure and its error message. Both Release architectures
execute all 20 tests, including the two normally ignored real-helper cases and
the stack/detail roundtrip and rejection tests. None are ignored or filtered.

The sustained fixture measures native controller and target CPU/memory/handles,
and reconciles every attempted call against delivered records and explicit
transport drops. See `sustained-capture.md` for its bounds and reproduction
commands. This does not measure the complete desktop WebView process tree.

Other Windows builds, cross-user/elevated IPC, hardware CET enforcement,
complete desktop Release binary
distribution reconstruction still need their own evidence. Kernel ETW session creation on this
medium-integrity host returns access denied (5). User evaluation is excluded
from the technical acceptance criteria.

The [desktop probe](desktop-evidence.md) separately exercises the bundled UI with
matching Debug helpers. Both architectures receive actual native events, filter
and export them, detach while the target survives, and exit normally. Raw Job
samples include WebView children and separate target resources. The hidden-window
scope and sampled working-set sums are not a foreground performance score.

The retained clean source archive from `ae26920` was extracted without Git metadata and
rebuilt with the pinned Node/CMake/MSVC/SDK configuration. npm installation,
frontend build/validation and both complete native Debug suites passed. The
frozen reconstruction producer retained source, command, compiler and binary
hashes. The archive contains 816 source files plus its manifest (817 ZIP entries)
and has SHA-256
`414d08f34436aaf086ee314421520a0b52e356a5f06818978b6263924dc479f9`.
Both architectures executed all 24 CTests, including the native stack component
and failed-launch regression. The extracted-source UI suite executes all 18
polling, terminal-tail, WOW64, stack, command and schema regressions, plus the
200,000-row worker/count check. The archive includes the optional native stack
implementation, shared observation schema, 92-case corpus and CLI validator.
All cases actually ran; none were skipped or disabled.
This archive predates capture-detail policies, so it is historical evidence for
the current product. A fresh archive must reconstruct those changes before the
source gate can pass again.
Revalidation rejects 31 malformed or altered readiness/source-evidence cases,
including command, compiler, binary, test and frontend records.

During the previous `7e290fc` reconstruction, an earlier attempt passed both test
suites but failed final source closure:
an independently executed dependency inventory had generated a Python cache
file in the extracted source. The inventory now disables bytecode writes before
local imports. Its BOM also uses locked package names instead of checkout and
workspace directory labels. The failed attempt remains recorded as failed.

That corrected archive passed in a fresh directory. Running its extracted
inventory afterward produced a byte-identical 339-component BOM, including
metadata, with SHA-256
`137ed5dccff850b027640f13a157af5957769705b15608a5c681628587348179`.
The direct CLI created no source cache; complete source closure and every
retained reconstruction artifact revalidated afterward. This BOM comparison is
evidence from that previous reconstruction. The `2e7d85b` reconstruction's first
local attempt began before packaging finished and failed on the missing archive,
before any build command. After packaging exited successfully and its contents
and hash were checked, the untouched archive passed all eight ordered commands
in a fresh directory. Both failed attempts retain their original status and logs.

The dependency graph and advisory evidence now remove the five reachable UNIC
warnings while
retaining two warnings outside the Windows graphs. Native Release, broader
platform and performance claims remain subject to the separate limits above.
The preceding integrated report has seven passed scopes, zero failed scopes and
ten unverified scopes. The readiness/corpus source changes make its source-bound
inputs historical; it is not a current-source verification result. That report
combined dependency maintenance, Release backend, actual desktop, advisory,
inventory, typed-ABI and competitive-semantics evidence. Fresh source
reconstruction and the complete profile-cost gate remained unverified, so it
returned code 2. Its readiness controls rejected 17 malformed cases;
the 31-case source-control result above belongs to the preceding archive. All failed
attempts and their raw logs remain distinct from the successful evidence sets.
See `source-build-contract.md` for reproduction and
`technical-readiness.md` for the fail-closed artifact verification policy.

## Capture readiness and coordinated caller

The readiness change passes 25/25 native Debug CTests on each architecture,
including the new corpus-control test. The production attach captures exactly
58 independent calls and restores its hooks while the caller remains alive.
Eight test-Agent fault flows cover missing readiness in bounded and continuous
mode, policy mismatches, duplicate readiness, pre-HELLO readiness, initialization
failure and readiness after shutdown. The fixture installs no hooks.

Native/Node JSON validation passes 2,544 cases per architecture. Native session
validation passes 228 cases, including active daemon discovery in `starting`.
Actual retained, streamed and failed launch checks pass on both architectures;
failed startup never announces running and retained capture emits no trace
batches. Twenty shared cases also check the published readiness schema.
See [capture-readiness.md](capture-readiness.md) for the protocol, bounded waits,
compatibility requirement and reproduction tools.

These changes prepare comparable paced desktop cost measurements. The prior
native profile and competitive packs remain historical until rerun against the
new source fingerprint. They do not pass the full profile-cost gate.

The final readiness revision also passes complete `npm run verify`, including
22 frontend regressions, the 200,000-event worker check and the real collector
fixture. Both Release Rust backends pass 20/20 with the current Debug helpers.
Typed ABI evidence and its runtime-support source fingerprint were regenerated
after the lifecycle-retention fix.

Actual Release desktop checks with the updated Debug native tools pass on both
architectures using default preview with stacks Off. Each exports 240 events,
with zero loss, complete terminal drain, target survival after detach and normal
owned-process cleanup. This validates startup-state integration; it is not the
planned comparable profile-cost matrix.

## Desktop readiness delivery and corpus validation

The current Debug native revision passes 26/26 CTests on x64 and x86. The new
readiness-delivery test exercises the actual sender against temporary and
permanent lock contention, a full message pipe with delayed or absent drainage,
and lifecycle stop. Initial readiness retries for up to one second on its worker;
ordinary hook diagnostics remain single-attempt. Failed delivery increments the
drop counter once. The production-export checks still reject test-only exports.

Both Release backends pass 21/21 tests with the matching Debug helpers. Streaming
registration and helper creation now retain `starting`; only the authenticated
helper's readiness state can publish `running`. Complete frontend verification
passes 25 named regressions, including cancellation during startup and persistent,
deduplicated terminal failures. The 200,000-event worker check and real collector
fixture also pass. Both Release desktops pass six security tests and PE hardening.

Actual hook-free missing-readiness controls pass on both architectures. They
produce no trace events, retain the readiness timeout in the visible Output
panel, report successful cleanup and keep the target alive. Normal attach,
filter, stop and export also pass with zero recorded loss. The driver waits for
the actual initial enumeration completion audit before its idle sample; enabled
controls alone could briefly precede the initialization effect. Retained failed
attempts are not rewritten as passes.

The [coordinated corpus](desktop-corpus-costs.md) extends this integration check
to identical independent workloads and separately validates complete delivery,
resource accounting and bounded DOM observation intervals. Its desktop scope
does not establish complete capture-profile costs or native Release support.

The final matrix `build/desktop-corpus-bjh1xvw0` passes 120 fresh-process runs
across both architectures and six modes. It checks 54,000 caller invocations,
including 45,000 observed records, with exact ordering, zero recorded loss,
complete hook restoration and normal owned-process exits. Full raw-data
revalidation and 566 mutation rejections pass in
`build/desktop-corpus-controls-robz9og8`, including actual Windows sharing and
reparse-path controls. A preceding measurement failure remains retained: one
2233.85 ms sampling gap exceeded the unchanged 500 ms limit. Its cause remains
unresolved; diagnostic probes and partial runs do not replace the final matrix.

The final closure `build/g12y-closure-ovlxx18s` also revalidates the matching
Release backend (`backend-release-7oe6z8ll`), actual desktop integration
(`desktop-evidence-sjk9_qj7`) and missing-readiness controls
(`desktop-readiness-failure-u31tdg09`). The integrated report
`technical-readiness-gev24t6j/report.json` has three passed scopes, no failed
scopes and fourteen unverified scopes. It verifies only the supplied desktop,
backend and typed-ABI evidence; complete capture costs remain unverified. Fresh
source reconstruction and the other platform, release and comparison scopes
require separate evidence.

## Shipped source reconstruction, 2026-09-21

The clean `de63483` archive passes all eight reconstruction commands in
`build/source-rebuild-n0vgqmck`: pinned preflight, dependency installation,
frontend build/validation and both native Debug builds with 26/26 CTests each.
The extracted validator passes 39 rejection controls, including actual owned
process timeout cleanup. Its obsolete 23-test positive assertion was replaced
with exact required names after a retained failing run. Missing required tests,
duplicate names and an incorrect architecture cannot pass by matching a count.
The actual source-evidence controls pass 31 rejections in
`build/readiness-negative-_i0uahgn`; clean/dirty package provenance controls also
pass in `build/source-package-negative-k13_mug6`.

Current dependency inventory `build/dependency-evidence-0kc3_mcy` passes 339
components, 28 rejection controls and two positive groups. Advisory evidence
`build/advisory-evidence-bpgfje8o` reports zero known npm/Cargo vulnerabilities
and passes its mutation controls. The retained `proc-macro-error` and `glib`
warnings are absent from the current x64/x86 Windows dependency graphs.

Both Release backends pass 21/21 in `build/backend-release-moqar7aw`, including
its adversarial controls. Actual desktop integration and raw-evidence controls
pass on both architectures in `build/desktop-evidence-85hv0oce`. The integrated
report `build/technical-readiness-t47nswgx/report.json` has seven passed scopes,
no failed scopes and ten unverified scopes. The earlier full desktop corpus is
bound to `eb8a4f1`; the validator-only change makes its general source binding
historical. No current desktop-profile scope or complete performance claim is
inferred from that older pack. Native Release, other platform/privilege scopes,
hardware CET, complete costs and distribution/competitive evidence remain open.

## Local hardware CET and strict-target capture, 2026-09-21

`build/cet-evidence-ti6sd_2_` executes the independent x64 hardware CET probe,
its actual timeout/output-flood cleanup controls and 13 fresh caller targets.
Both policy-off return controls and strict valid return succeed. Strict
mismatched return produces the recorded second-chance `0xc0000409` exception
with invalid-return-address reason 57. The parent and child agree on policy;
normal controls require no forced cleanup.

The off/strict original and five capture configurations plus explicit strict
cancel execute 5,850 caller operations. All 4,950 monitored calls match the
independent semantics with zero recorded loss. Target policy remains strict
through capture and detach; hooks restore and each target exits normally after
release. The final consumer passes 270 rejection controls and nine positive
controls in `build/cet-negative-jitqylyh`, including actual failed Job assignment
cleanup, output bounds and a junction in the excluded build directory.

Repeated review reproduced and fixed delayed Job-accounting misclassification,
lost overflow diagnostics, missing lifecycle-frame handling, reordered readiness,
omitted history accounting, mismatched selection/HELLO and divergent retained
Agent/capture streams. Failed records remain retained. No further scoped
reproducible finding remained after the final raw and process/path controls.

`build/technical-readiness-z6atbi7a/report.json` rechecks the current source,
dependency/advisory, backend, desktop and CET evidence: eight passed scopes,
zero failed and nine unverified. The source/readiness controls pass again in
`build/readiness-negative-p28as81w`. CET coverage is the recorded Windows build,
x64 process policy and native Debug six-API corpus; other platforms, Release,
complete costs and broad competitive coverage retain their separate gates.
