# KN Win32 API Monitor

![KN Win32 API Monitor screenshot](screenshot01.png)

The [v0.1.0.5 release](https://github.com/kernullist/KnWin32ApiMonitor/releases/tag/v0.1.0.5)
includes the x64 portable desktop. See the [changelog](docs/CHANGELOG.md) and
[Windows validation matrix](docs/validation-matrix.md) for the tested configurations.

KN Win32 API Monitor is a modern Windows 10/11 API monitoring workstation for
security engineering, reverse engineering, debugging, and anti-cheat research.

The project is inspired by Rohitab API Monitor, but the implementation is being
rebuilt around a modern desktop UI, explicit native helper contracts, durable
capture artifacts, and generated API definition metadata.

## What It Does

- Launches supported targets and injects the monitoring agent through the
  controlled early-bird APC path.
- Attaches to already-running same-bitness, non-protected targets through the
  native helper path.
- Captures API calls through native IAT hooks and shared-memory event transport.
- Supports dynamic loader and resolver coverage for loaded modules,
  `GetProcAddress`, and `LdrGetProcedureAddress`.
- Stores durable `.knapm` replay sessions and supports target-free validation,
  replay, catalog indexing, trace indexing, and full-text trace search.
- Provides a Tauri 2 + React/TypeScript desktop UI for target selection,
  launch/attach control, trace browsing, filtering, highlighting, timeline
  views, replay, and catalog/search workflows.
- Uses generated API definition metadata for module/API IDs, groups, argument
  labels, decode aliases, enum/flag rendering, and coverage reporting.

## Current Coverage

The current definition and hook pipeline reports:

- Microsoft-source inventory candidates: `30,182`
- Defined APIs: `30,112`
- Compiled manual hooks available on x86/x64: `326`
- Additional compiler-bound typed wrappers on x86/x64: `6` (total `332`)
- Generic generated wrappers enabled: `0` (unverified ABI contracts are blocked)
- Differential-verified APIs: `6`, scoped to the recorded x86/x64 Debug corpus
- Data exports included as monitor targets: `0`
- Parameter metadata rows: `226,700`
- Parameters missing decode metadata: `0`
- API families: `62`
- API categories/groups: `476`
- Runtime support source: `generated/runtime-support.json`, shared by the
  generator, native selection policy, Agent, and UI
- Dynamic resolver substitution is restricted to the same compiled subset

The [executed comparison corpus](docs/competitive-evidence.md) records actual
x86/x64 original, KN Monitor, Frida and private ETW runs with source/binary hashes,
semantic comparisons and caller-measured latency/RSS. Its scope and unverified
platforms are explicit; it does not establish a general competitive ranking.

Catalog definitions do not imply safe runtime support. Opaque prototypes,
variadic calls, aggregates, and unresolved typedefs cannot use the old integer
dispatcher. Explicit unsupported selections fail before injection; module
selectors select only the compiled subset. ARM64 and ARM64EC are unsupported.
Manual hook availability does not certify semantic equivalence. Promotion needs
compiler-checked typed contracts and uninstrumented/instrumented comparisons.

Dynamic resolver substitution means a monitored `GetProcAddress` or
`LdrGetProcedureAddress` call can return a KN monitor wrapper instead of the
raw target function pointer when the requested API name is present in the
runtime hook table. Ordinal resolver lookups are classified for audit, but are
not substituted until ordinal metadata is added.

## Architecture

```text
apps/knmon-ui/          Tauri + React workstation UI
crates/knmon-tauri/     Rust command layer
native/                 C++20 helper, collector, controller, and agent code
contracts/              Versioned JSON contracts
definitions/            API definitions and metadata registries
generated/              Deterministic generated API/decoder/hook artifacts
docs/                   Architecture and design notes
samples/                Controlled sample targets
tools/                  Validators, generators, importer, and smoke tests
tests/                  Test and validation assets
```

The native path is intentionally explicit:

1. The helper owns process launch, attach, preflight, cancellation, and session
   lifecycle.
2. The injected agent keeps hot-path work compact and writes API events through
   shared memory.
3. The host-side collector drains committed transport records, decodes metadata,
   writes sessions, and reports drop/overhead counters.
4. Replay, catalog indexing, and trace indexing validate/read `.knapm` data
   without launching targets or reinjecting agents.

## Safety Boundary

The supported native monitoring paths are currently same-bitness user-mode
flows:

- x64 helper -> x64 target -> `knmon-agent64.dll`
- Win32 helper -> x86 target -> `knmon-agent32.dll`

Cross-bitness injection, protected-process bypass, manual mapping, stealth
loading, kernel-mode capture, skip-call, forced return values, memory editing,
and broad inline detours are not enabled by default and require separate design
review.

Data exports are excluded from the runtime monitoring target set because they
are not callable APIs.

## Prerequisites

- Windows 10/11
- Node.js 24.21.0 LTS for reproduction (supported: 22.18+, 24.x, 26.x)
- Rust toolchain with Cargo
- CMake 3.24 or newer
- Visual Studio Build Tools with a C++20-capable MSVC toolchain
- WebView2 runtime for Tauri desktop execution

Optional:

- Win32/x86 MSVC components if you want to build the x86 helper/agent/target
  tree.

## Install

Clone the repository and install JavaScript dependencies:

```powershell
git clone https://github.com/kernullist/KnWin32ApiMonitor.git
cd KnWin32ApiMonitor
npm run source:check
npm ci
```

Configure and build the native x64 tree:

```powershell
npm run native:configure
npm run native:build
```

Build the desktop UI:

```powershell
npm run build
```

Or use the repository build script:

```powershell
.\Build.ps1
```

Release builds preserve `VERSION`. Add `-BumpBuildVersion` to the first Release
build only when preparing a new build number.

```powershell
.\Build.ps1 -Release
```

Optional Win32/x86 native build:

```powershell
.\Build.ps1 -SkipUi -Win32
```

## Run

Run the Tauri desktop app:

```powershell
npm run tauri:dev
```

Run the browser/Vite UI only:

```powershell
npm run dev
```

Browser/Vite mode is useful for UI work, but native launch/attach actions
require the Tauri desktop runtime and built native helper binaries.

## Open and export saved sessions

1. In the desktop toolbar, choose **Open session** and select the session
   directory containing `manifest.json`. A `.knapm` session is a directory.
2. The helper validates the session before replacing the current view. Canceling
   the picker or failing validation leaves the current trace in place. A search
   hit loads a window ending at that event. Opening a folder or a hit clears
   display filters so the new selection can be seen.
3. **Export JSONL** saves all retained rows, including rows hidden by display
   filters. The size shown for the session measures this UTF-8 export. Replay
   requests at most 5,000 events and 6 MiB of trace data. Use the trace index to
   find earlier events and keep the original session for the complete history.
4. **Call Tree** shows process-local root call IDs when available. Missing IDs
   appear as `#?`. Nested calls are unavailable in the current capture format.

## Local app control

Use the root scripts when you want simple local app control:

```powershell
.\Start-App.ps1
.\Stop-App.ps1
```

Source archives must contain hydrated Git LFS payloads. Run `npm run source:check`
before building; a verified checkout can use `npm run source:hydrate` to fetch them.
Use `python tools/source/package-source.py --output dist/release/knmon-source.zip`
from a clean tracked checkout to produce a complete source ZIP with per-file hashes.
Build inputs and the toolchain baseline are documented in [the source build contract](docs/source-build-contract.md).

## Native Helper Examples

List target processes:

```powershell
build\native\Debug\knmon-native-helper.exe list-targets
```

Launch the controlled sample target:

```powershell
build\native\Debug\knmon-native-helper.exe launch-sample
```

Run the broad API exerciser target for UI Launch/Attach validation:

```powershell
build\native\Debug\knmon-api-exerciser.exe --once
build\native\Debug\knmon-api-exerciser.exe --api-exerciser --delay-ms 250
```

Capture the controlled sample target:

```powershell
build\native\Debug\knmon-native-helper.exe capture-sample
```

Attach to an already-running supported same-bitness target:

```powershell
build\native\Debug\knmon-native-helper.exe attach-capture --pid <pid> --duration-ms 3000
```

Write and validate a replayable session:

```powershell
build\native\Debug\knmon-native-helper.exe capture-sample --write-session captures\latest-sample-fileio
build\native\Debug\knmon-native-helper.exe validate-session --session captures\latest-sample-fileio
build\native\Debug\knmon-native-helper.exe replay-session --session captures\latest-sample-fileio
```

## Validation

Validate API definitions, generated decoder tables, inventory, plans, importer
fixtures, and the runtime support policy gate:

```powershell
npm run defs:validate
```

Regenerate definition artifacts when intentionally changing API metadata:

```powershell
npm run defs:bulk-expansion
npm run defs:generate
npm run defs:inventory
npm run agent-hooks:generate
```

Run the core build checks:

```powershell
npm run build
npm run native:build
```

Run the generic profile smokes used to verify the current broad hook table:

```powershell
npm run tier1-generic:smoke
npm run tier2-generic:smoke
```

Run the broad API exerciser target smoke:

```powershell
npm run api-exerciser:smoke
```

Run the repository verification suite, native tests and packaging checks after
building the Debug trees.

```powershell
npm run verify
ctest --test-dir build/native -C Debug --output-on-failure
ctest --test-dir build/native-win32 -C Debug --output-on-failure
cargo test --locked --manifest-path apps/knmon-ui/src-tauri/Cargo.toml
.\tools\source\verify-release.ps1
```

Additional focused native smokes are available under `tools/native-smoke/`.

## Definition Reports

Print the current definition and inventory report:

```powershell
npm run defs:coverage
```

Check generated agent hook coverage directly:

```powershell
npm run agent-hooks:check
```

Expected current hook check:

```text
Generated agent hook definitions. required=332 manual=326 typed=6 generated_generic=0 covered=332 chunks=0
```

## Release Package

Build the desktop and native binaries from the same checkout, then create the ZIP.

```powershell
.\Build.ps1 -Release
.\Release.ps1
```

Include an already-built Win32/x86 native tree:

```powershell
.\Release.ps1 -IncludeWin32
```

The ZIP is written under `dist\release\`. Extract it and run
`knmon-ui.exe` from the extracted folder. The x64 native helper, agent, and
collector binaries are copied beside the desktop executable so the app can run
without repo-relative paths. Optional Win32/x86 binaries are copied under
`win32\`. The package selects the x64 Tauri executable first and falls back to
the host build only when its PE architecture is x64. Required native binaries
must match `VERSION`. Use `-NoUi` for a native-only archive without a desktop
entry point. `-Overwrite` replaces an existing ZIP after compression succeeds.

## License

KN Win32 API Monitor is licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE).

## Design Docs

- [Product Design](docs/product-design.md)
- [Architecture](docs/architecture.md)
- [Definition Schema](docs/definition-schema.md)
- [Resolver-Returned Pointer Instrumentation Design](docs/resolver-returned-pointer-instrumentation-design.md)
- [Roadmap](docs/roadmap.md)
