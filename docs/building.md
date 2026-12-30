# Building

This page lists how to build, test and package each front end. Games are never part of a build: point `ADV_SAMPLES` at your own game folder when a command needs one.

To build installable apps on an Apple silicon Mac, run `python3 tools/macos/package_launcher.py mac`, `ios`, `android`, or `all`. Before compiling, it lists every missing tool with the command that installs it. See [Launcher](#launcher).

## Requirements

- Rust stable with rustfmt, and Python 3.
- CMake, for the test-only Unicorn reference in `adv-unicorn`.
- For video: FFmpeg 8 headers and libraries, and libclang for bindgen. Set `FFMPEG_DIR` to the FFmpeg root with `include` and `lib`, and `LIBCLANG_PATH` to the folder holding libclang. The libraries must match the target architecture.
  - Development on a Mac may use Homebrew: `brew install ffmpeg@8`, then `export FFMPEG_DIR=$(brew --prefix ffmpeg@8) LIBCLANG_PATH=$(dirname "$(dirname "$(xcrun --find clang)")")/lib`. `tools/check.py` fills in these two values by itself when they are unset, as do `tools/env.py`, `tools/lint.py` and `tools/smoke.py`, which share that discovery with the iOS and Android toolchains.
  - Release packages never use Homebrew: they link the pinned static FFmpeg that `tools/macos/build.py` builds (below). On macOS, `media` also links the system VideoToolbox and CoreMedia frameworks required by that build.
  - Without FFmpeg, everything except `media` builds and tests: leave out `adv-shell/media` and test single crates with `-p`, since the workspace suites (`cargo test --workspace`, `cargo test-full`) build the launcher.
- For the launcher: Node.js and pnpm.

After cloning, install the pre-commit hook:

```sh
python3 tools/check.py --install-hook
```

The hook runs `tools/check.py` on what is staged: formatting, whitespace, privacy, layering, specs, the document list and, when the launcher changed, its type check and build. Run `pnpm --dir apps/adv-launcher install --frozen-lockfile` once before committing launcher changes.

## Command-line runner

`adv-run` runs a game with or without a window. `gpu` adds native Vulkan and Metal rendering and `media` adds video through FFmpeg.

```sh
cargo build --release -p adv-run
FFMPEG_DIR=<ffmpeg> LIBCLANG_PATH=<libclang dir> \
  cargo build --release -p adv-run --features adv-shell/gpu,adv-shell/media
```

For Wine64 file playback through DirectShow, build the CLI with
`cargo build --release -p adv-run --features adv-shell/media` using the
FFmpeg environment above. This enables file decoding, PCM mixing and
video presentation. Custom filter graphs and other playback APIs have
separate support requirements.

A dynamic media build needs the FFmpeg libraries next to the runner or on the library search path. Without `media`, video sources fail with `VFW_E_UNSUPPORTED_STREAM` and the report records the gap. `adv-run --help` lists the options.

## Checking Windows guest architecture parity

The existing runner is the i386 baseline. Reading an AMD64 PE32+ header, executing
a freestanding function, or cross-compiling the launcher does not establish
that it runs Windows x64 games. Here AMD64 describes the *guest*: it does not
select an x86-64 host backend. Use the same runner and ordinary game-launch path
for both guest builds; a platform Wine installation is not a substitute.

When extending the guest architecture, build both versions of small
redistributable guest probes from the same sources where possible. Compare
guest-visible return values, file contents, exception results and callbacks,
not internal pointer values or elapsed wall time. Use a Windows reference or a
separately validated ABI oracle for architecture-specific expectations. Use
`tools/cpu/test-mov16-native.ps1`, `tools/cpu/test-segment-native.ps1`
and `tools/fixtures/build-pe-padding-native.ps1` as examples of native
sampling. They target the old guest: the AMD64 probe must be built as a
64-bit application and run on native Windows x64, not under WoW64. Hash
the executable; run those exact bytes on Hitode, compare deterministic
output to the native run, and record the Windows build. Neither an ELF
probe using the Microsoft calling convention nor two matching emulator
results establishes Windows behavior.

For an import-free calculation on x86-64 Linux with GCC and GNU binutils,
the manual probe verifies the native result and that the PE contains the
same executable code. It reports the generated PE's SHA-256:

```sh
python3 tools/cpu/win64_abi_probe.py --calculation score_sum
python3 tools/cpu/win64_abi_probe.py --calculation score_sum --adv-run path/to/adv-run
```

`weighted_score` and `clip_coordinates` are additional calculation choices.
Native results are 76, 18 and 13 for `score_sum`, `weighted_score` and
`clip_coordinates`, respectively. Passing `--adv-run` requires the exact
guest result and a fresh success report. An unsupported instruction is a
guest failure, not a passing probe. Keep the same PE hashes when comparing
two runner builds, since compiler output can vary by toolchain.
This optional check does not run in CI.

If the runner lives on another host, transfer the authored PE without rebuilding
it. Set `BUILD_SHA256` to the digest printed by the builder, not a digest
calculated from the received file. For `score_sum` on a target with Python 3,
an existing `adv-run`, and `shasum`:

```sh
fixture=win64_score_sum.exe
printf '%s  %s\n' "$BUILD_SHA256" "$fixture" | shasum -a 256 -c - || exit 1
work=$(mktemp -d) || exit 1
status=0
adv-run --headless --backend interpreter --exe "$fixture" --seconds 3 --report "$work/report.json" || status=$?
python3 tools/cpu/win64_abi_probe.py --calculation score_sum \
    --check-result "$fixture" "$BUILD_SHA256" "$work/report.json" "$status"
```

The checker only reads the fixture and recorded result; it does not start a
process or require the x86 compiler. Use a fresh report directory for every
run: the report describes the observed entry, exit and instruction count,
but does not itself identify the fixture by digest.

To collect a native Windows reference for the authored `score_sum` probe,
copy the `target/win64_score_sum.exe` produced above to a native x64 Windows
machine, along with the SHA-256 printed by the build. In 64-bit PowerShell,
compare the digest before running those exact bytes:

```powershell
$expectedHash = 'paste the build SHA-256 here'
$exe = (Get-Item -LiteralPath .\win64_score_sum.exe).FullName
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'Fixture SHA-256 differs from the build'
}
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
if ($cpu.Architecture -ne 9 -or -not [Environment]::Is64BitProcess) {
    throw 'A native x64 Windows host and 64-bit PowerShell are required'
}
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, BuildNumber
$probe = Start-Process -FilePath $exe -PassThru
if (-not $probe.WaitForExit(5000)) {
    $probe.Kill()
    throw 'score_sum did not exit within five seconds'
}
"score_sum process exit: $($probe.ExitCode)"
if ($probe.ExitCode -ne 76) { throw 'Expected native process exit 76' }
```

Record the actual Windows build, digest and exit value. A Linux oracle result
is not a Windows run. Even a matching native result verifies this calculation,
not Wine startup or title compatibility.

The authored Win64 fixtures follow the same native-sampling rule as the
Win32 probes: sample those exact hashed bytes on native Windows x64 once,
freeze the SHA-256 values and process exits, then compare Hitode on a
supported AArch64 host with that frozen table. Hitode does not need to run
on Windows for this comparison. The frozen oracle is
`tools/cpu/win64_windows_oracle.py`. It includes the integer ABI pair, the
GCC calculation images, the JIT calculations, the ISA flags probe, the
Clang compiler probes and the import pair. Native Windows Server 2022
build 20348 exited 0, 73, 76, 18, 13, 78, 27, 88, 1073749888, 76, 18, 13,
5741548, 0, 1, 56, 136 and 47 for those executables, in that order.
`hitodelink.dll` is a companion image, not a process.

```sh
python3 tools/cpu/win64_windows_oracle.py --build
python3 tools/cpu/win64_windows_oracle.py --adv-run path/to/adv-run --require-jit
python3 -m unittest discover -s tools/cpu -p 'test_win64_windows_oracle.py'
```

`--build` rebuilds the fixtures and requires the frozen hashes. The rebuild
needs the MinGW-w64 `kernel32` import library for the import pair.
`--output-dir` is resolved from the caller's working directory. `--fixtures`
accepts a transferred directory instead. With `--adv-run`, the interpreter
must report each executed guest exit equal to the frozen Windows process
exit. The JIT must do the same for the images the shared executor already
runs, including import-bearing images. A matching interpreter and JIT
result is not a Windows match unless each equals the frozen native exit.
The GCC `score_sum`, `weighted_score` and `clip_coordinates` images are
frozen Windows samples. Those GCC PEs contain `ENDBR64` and an import
directory. The interpreter and JIT must match the frozen Windows exits
76, 18 and 13. The integer ABI pair is also import-bearing; both backends
must match exits 0 and 73. The Clang compiler probes of the same
calculations remain import-free Hitode comparisons. The import-free
ISA flags probe covers `ENDBR64`, flag, shift, string, MXCSR and packed
converts; the interpreter and JIT must both match the frozen Windows
exit 1073749888. The import EXE ends with `ExitProcess`; keep
`hitodelink.dll` beside it. The interpreter and JIT must both match the
frozen Windows exit 47. This optional check does not run in CI.
A Windows `adv-run.exe` is still unavailable, so Hitode execution on
Windows stays untested.

The freestanding AMD64 console report distinguishes `time_limit`,
`instruction_limit`, `unsupported_instruction`, `memory_fault` and
`load_failure`. Each of those stops reports `guest_exit_code` as `null`
and a nonzero host process status. Limit reports keep the instructions
already retired.
The standalone stack can commit one adjacent page of its PE reserve after
a completed downward stack-pointer move. It does not retry access faults
or emulate Windows guard-page exceptions.

The interpreter and the AArch64 JIT share one AMD64 console loader and
executor: image mapping at the preferred base or a DIR64-relocated base,
TEB/PEB, static TLS, TLS callbacks, the entry frame, adjacent stack growth
and stop reporting. A relocatable EXE uses another free base when its
preferred range cannot be mapped.
The same executor runs cooperative guest threads for `CreateThread`, waits,
TLS and process exit. Each thread has its own TEB, stack and static TLS copy.
After a relocatable EXE rebase, the console layout entry is the loaded entry.
Builtin thunks also bind `_beginthreadex`, `_endthreadex`, `VirtualQuery`,
`GetModuleHandleExW`, `DisableThreadLibraryCalls`, vectored handlers,
condition variables, SRW locks and `InitOnceExecuteOnce`.
The JIT binds imports through that shared loader. A declined instruction
or unsupported call runs one interpreter step and then continues.

Software surfaces stay in the shared `adv-device` store. That store names
guest pixels with addresses wider than 32 bits. The 32-bit Wine fronts
convert those addresses and reject values outside a 4 GiB window. The AMD64
console installs no GDI, DirectDraw, Direct3D, DirectSound, DirectShow or
input fronts. A Wine64 session adapts those fronts onto the same store.
The Wine64 memory DC can select and restore bitmaps of their actual extent;
ordinary GDI pixel copies preserve source and destination offsets when clipped.
This does not implement arbitrary raster operations or physical-window presentation.
Solid GDI stock brushes use their actual colors for `PatBlt` and `FillRect`,
including hollow brushes and signed clipping. Pattern brush creation and
unsupported brush families and raster operations remain incomplete.
Wine64 DCs select fonts independently of bitmaps. Glyph outlines, ANSI and
Unicode metrics, wide run extents, memory fonts and horizontal `TextOutW`
use the shared text backend. The Wine64 ANSI default is code page 932.
Visible macOS sessions display MessageBox prompts as sheets. Dialog templates
and edit controls are separate and remain incomplete.
Virtual window drawing contexts now have matching release and paint lifetimes.
Destroying a window retires its contexts and software surface.
On macOS, omit `--headless` to run Wine64 with a native window. AppKit
dispatches input on the main thread. Window events, frame deliveries and
worker completion wake the same run loop. Pass `--audio` for DirectSound
playback through the host device. The Wine64 report includes the device
status, callback count and non-silent sample count when output is mounted.
Headless runs and runs without `--audio` advance playback on guest time.
A visible window alone does not establish that the guest has presented a frame.
The Wine64 Direct3D9 factory reports one virtual adapter and its current
software desktop mode. It does not enumerate physical adapters or promise
fullscreen display-mode switching.
Single-level software textures support dirty-region uploads from system
memory to a matching default-pool texture through `UpdateTexture`.
The windowed COPY swap effect composes translated regions into the virtual
client surface, preserving pixels outside the copied area. In-bounds scaled
copies use the shared linear GPU sampler when available. Clipped scaling
remains unsupported. The macOS window displays the latest presented frame.
DirectSound exposes cooperative level selection and one cached primary
buffer per device, with priority-gated classic format descriptions. Secondary
PCM uses the shared mixer for classic and extensible mono and stereo
formats. Direct primary playback and writes remain unsupported.

`adv-run --wine DIST` starts an AMD64 image when `DIST` holds a Wine64
tree (or `DIST/win64`). The shared `--backend` default is `jit` on
AArch64; `--backend interpreter` selects the interpreter. The block
engine keeps the interpreter for fallbacks, faults and re-entrant guest
callbacks. `--frames` stops after N presented frames. `--no-time-skip`
disables Wine64 startup and Ctrl time skip. `--no-code-cache` bypasses
the AMD64 disk code cache under `--data-dir/artifacts/amd64-code/v3`.
The tiered engine persists optimized blocks only. Older cache versions are ignored.

For Maltoria, pass the directory containing `wine11-sse-strip/` and
`wine64-dist/` as `--wine`. The CLI also accepts `win32/` and `win64/`.
Cross-architecture child launch replaces the runner in place and preserves
the common root and PID. The two guest architectures keep separate prefixes.
Build both MinGW fixtures with `python3 tools/wine/cross_arch.py build DIR`
and run `python3 tools/wine/cross_arch.py run DIR --wine DIST --adv-run RUNNER`.
The `adv-run-vX.Y.Z` workflow verifies the signed CLI and both archives before
publishing the v2 manifest on `runtime-channel-v2`. Prerelease tags go to
`runtime-channel-beta`; the legacy `runtime-channel` is reserved for v1.
`--env NAME=VALUE` adds allowlisted Wine64 guest environment extras.
`--cdrom` mounts read-only disc images on Wine64; `--install-dir`
redirects `C:\Program Files` to a host folder. Streaming stores,
prefetch hints and common packed-pixel operations run in translated
blocks. The performance counter uses the same monotonic origin as the
shared tick counts and runs at 10 MHz.
Guest threads share the process synchronization device and handle cache.
SYSCALL and thunk entries still leave native slices
through the session dispatchers. The session relocates a builtin whose preferred base is
already taken and returns that module's Unix function table. Win32k
system calls from guest `win32u` go through the same GDI, user and
input fronts. In a macOS window, mouse input follows the D3D9 presentation
window. Clicks use client coordinates, while wheel events, `MSG.pt` and
`GetCursorPos` use guest screen coordinates. A lone guest thread can wait
in `GetMessage` until the host supplies input.
The freestanding console path remains `--headless --backend interpreter`
without `--wine`. Tests that need the Wine64 tree read `ADV_WINE64_DIST`.
Unset, they print `skipped`; that run is not a pass. Hashed probes cover
the file, GDI, DirectDraw, Direct3D 9, DirectSound, DirectShow and input
paths. Run each Wine64 probe in its own test process. The embedded server
accepts one prefix per process, including when tests run serially.
Each records its SHA-256 and does not freeze a Windows exit until those
exact bytes have one native Windows x64 sample. This host does not run
Hitode on Windows. These experimental probes do not establish complete
guest initialization or game compatibility.
The Wine64 mapped-file comparison uses retained file identities for newly
recorded section views, not display names. Bootstrap images and private ranges
without section provenance remain unsupported; the existing unmap service does
not yet release guest memory.
A null-base `MEM_RESERVE` request for read-write private data uses a separate
bounded address range and commits backing pages on demand. Overlapping commits
retain existing bytes and `MEM_RELEASE` frees the owned pages. Other allocation
profiles, decommit and executable protection are not part of this data service;
the existing committed-page quota is unchanged.
Wine64 C: file lookup walks the configured prefix, the read-only Wine
distribution and, for reads, the executable's directory as a read-only
game root, using case-insensitive name matching and directory-relative
non-symlink opens. Relative names with a live file directory handle
retain its scope; distribution and game roots remain read-only, and a
mutation of an existing game-root file copies it into the prefix first.
Unrooted relative names still use the existing prefix namespace; this
does not expose the host Z: drive.
Wine64 synchronization uses named Wine server objects for mutexes, semaphores,
ordinary non-APC timers and directory handles. Their non-alertable immediate
and bounded relative waits consult the server; indefinite unsignaled waits,
APCs, cross-thread scheduling and other legacy wait handles remain incomplete.
Basic timer queries report server state and remaining time for unset timers
and absolute deadlines. Relative deadlines require the server's monotonic
clock basis and are not supported by this query path.
The server-only synchronization contract can be run with a distribution that
contains the matching PE modules and Unix libraries; the server runs
in-process, so no host `bin/wineserver` binary is required. It is deliberately
ignored in the ordinary test suite and must be selected explicitly. Startup
errors preserve bounded server diagnostics instead of only reporting an
absent socket.

```sh
ADV_WINE64_DIST=DIST cargo test -p adv-runtime --lib live_server_mutex_semaphore_timer_contract -- --ignored
```

The single UI queue retrieves messages posted to its windows or to the
current thread. An empty PeekMessage leaves the output untouched. A
GetMessage with no matching message needs a blocking host event pump,
which this front does not yet implement. Physical input delivery and
window-procedure dispatch are not validated by this queue test. The current process
starts DPI-unaware; a supported Wine DPI context may be set once and queried
again. This is awareness state, not monitor scaling or a physical DPI measurement.

For independent public-API startup checks without game files, build the eight
authored x64 probes with MinGW-w64 and run them with an existing Wine64
distribution and a built Hitode CLI:

```sh
python3 tools/wine/win64_startup.py build target/win64-startup
python3 tools/wine/win64_startup.py run target/win64-startup --wine DIST --adv-run RUNNER
```

The probes check that both system tick counters and multimedia time advance,
and exercise mutex, semaphore, waitable timer, and case-insensitive global
atom behavior, suspended-thread resume, and overlapping commits of a
non-executable reserved region without losing existing bytes. Each case runs
in a fresh temporary data directory and prefix.
A stalled case times out without suppressing the others. Success requires a
Wine64 guest-exit report of 323 and host status 67. This is an authored
behavior contract, not a frozen native Windows result. Build and run may
be done on different hosts using the same eight files.

The AMD64 interpreter executes `MOV` to or from `CS`, `DS`, `ES`, `FS`, `GS`
and `SS`, which Wine64 `RtlCaptureContext` uses.

On supported AArch64 hosts, the AMD64 headless console accepts an
explicit `--backend jit` for import-bearing and import-free images, covering
8-bit through 64-bit register MOV and immediate MOV,
64-bit MOV between RBP and RSP, ADD RSP and SUB RSP with a sign-extended immediate, scaled LEA,
register MOVZX, MOVSX and MOVSXD,
canonical register or memory ADD, ADC, SUB, SBB, CMP, TEST, XOR, AND, OR, INC, DEC, NOT or NEG,
including 8-bit and 16-bit forms, sign-extended immediate forms, shifts and rotates by 1, CL or imm8,
IMUL, XCHG, BSWAP, CBW, CWDE, CDQE, CWD, CDQ, CQO, bit tests, bit scans, NOP and prefetch hints,
register CMOVcc, SETcc, CLC, STC, CMC, CLD and STD,
direct Jcc or JMP with 8-bit or 32-bit displacements, and register or memory JMP,
legacy register MOVSS, PXOR, XORPS, XORPD, PAND, ANDPS, ANDPD, POR, ORPS, ORPD, PANDN, ANDNPS or ANDNPD,
MOV, LEA, MOVZX, MOVSX, MOVSXD, CMOVcc, immediate stores, MOVNTI stores, XCHG, XADD, CMPXCHG and CMPXCHG8B with a canonical memory operand,
GS memory operands and GS LEA, absolute addresses, memory PUSH or POP, memory CALL,
one-operand MUL, IMUL, DIV and IDIV, three-operand IMUL with a memory source,
MOVSB through MOVSQ, STOS, CMPS and SCAS, including one element of a REP or REPNE form,
register PUSH or POP, immediate PUSH, LEAVE, direct, register or memory CALL,
RET or RET imm16, and prefix-free `CPUID` and `RDTSC`.
The shared loader binds `gs_base` to the TEB, so a GS dereference uses that
base. LEA ignores the GS base. A GS dereference still declines while
`gs_base` is clear.
A checked root return finishes execution. A declined instruction or
unsupported call runs one interpreter step on the same executor. An
instruction that the interpreter also rejects still stops as
`unsupported_instruction`.
`instructions` counts all retired guest instructions;
`native_instructions` counts native register, vector, control, `CPUID` and `RDTSC` steps. Memory transfers use native
address calculation followed by a checked guest access. Completed reads and writes appear
separately as `checked_read_instructions` and `checked_write_instructions` when nonzero.
Console JIT reports also include a `jit_stats` object with the runtime's existing
counters. `optimized_blocks` counts blocks compiled or promoted at the optimized
tier, not instructions retired there. `fallback_count` counts fallback events;
`interpreter_instructions` is a separate instruction count. These counters describe
that console run, not a native-only pass or a performance measurement of a game.
Interpreter, Wine64 and rejected-start reports do not include `jit_stats`.
The interpreter and default routing remain unchanged.

`python3 tools/cpu/win64_abi_probe.py --calculation jit_index` builds the
matching PE and checks the full 64-bit result on native x86-64 Linux.
Add `--adv-run path/to/adv-run` to require a JIT-capable AArch64
runner or its local wrapper. The `jit_index` and `jit_add` cases must
report guest exit 78 and 27 respectively; each retires four guest
instructions, three native.
The `jit_packed` case must report guest exit 88, with 14 retired guest
instructions and 13 native. The fixture writes only volatile XMM0-XMM5
and uses higher registers only as sources. Guest XMM registers start
at zero, so this checks dispatch and retirement, not vector values.
The seeded packed CPU test checks full vectors, including high destinations.

Paired compiler probes record interpreter and JIT results for the same
import-free PE. On x86-64 Linux with Clang and GNU binutils:

```sh
python3 tools/cpu/win64_compiler_probe.py
python3 tools/cpu/win64_compiler_probe.py --adv-run path/to/adv-run
```

The runner cross-compiles the existing C calculations with Clang and
builds authored RCX and RSP adjustment probes. Interpreter results are
76, 18, 13, 5741548 and 0 for `score_sum`, `weighted_score`,
`clip_coordinates`, `stack_frame` and `sse2_abi`. `adjust_rcx` returns
1. `adjust_rsp56` and `adjust_rsp136` return 56 and 136. An AArch64
runner or its QEMU wrapper is required for the JIT column. The RCX and
RSP adjustments, `weighted_score`, `clip_coordinates` and `stack_frame`
match the interpreter, as do `score_sum` and `sse2_abi` through interpreter
fallback. A pass requires the host status to equal the
low eight bits of the guest exit. `--require-jit` needs `--adv-run`.
The check writes `target/win64-compiler-probes/results.json` with
`complete` set only after every selected case finishes. This optional
check does not run in CI.

`python3 tools/scenarios/run.py run --adv-run BIN --wine DIST` checks
build-to-build guest outputs, not agreement with Windows. On a native
AArch64 host `tools/cpu/arm64-check.sh REF` checks execution results with
both the plain and strict judges. Keep failures separate from untested
guest or host combinations.

| Check in order | What must be observable |
| --- | --- |
| Image and address space | Keep i386 parsing and 32-bit wrap semantics. Load an AMD64 image at its preferred base above 4 GiB and at a different base; resolve imports and TLS; distinguish two addresses with equal low words. Section RVAs stay 32-bit; image VAs and PE32+ thunks do not. |
| CPU and machine | Exercise REX, register aliases, RIP-relative addressing, flags, control flow, integer and FP/SIMD state, `CPUID`, `RDTSC` and precise faults in the interpreter; compare the AArch64 translation path to it, including page changes and arithmetic across 4 GiB. Invalid instructions or missing services cannot count as successful exits. |
| ABI and process | Observe Windows x64 integer/vector arguments and returns, stack alignment, shadow space, stack arguments, preserved registers and callbacks. Exercise thread-local state, startup, Windows unwind tables, exceptions, thread switches, query, vectored handlers, condition variables and SRW locks without truncating pointers. |
| Wine and device fronts | Start the paired application through the normal CLI with the corresponding Wine PE modules and Unix libraries. Exercise files/registry, threads and waits, window messages, COM calls, drawing, input, audio and media; verify data as well as exit status. Record which Wine distribution was used and whether a test skipped. |
| Delivery and play | Test architecture selection in the distributed CLI and launcher; check coexistence of the two runtimes without changing existing i386 installations. On each supported host/front end run a reproducible scenario, then use the existing complete-chapter compatibility criterion with authorized content before claiming that title works. |

For a quick pre-change baseline, install the hook and run:

```sh
cargo test --locked -p adv-pe -p adv-cpu-core
cargo build --locked -p adv-run
cargo run --locked -p adv-run -- --help
```

These commands do not exercise a Wine process, native AArch64 code, a GPU or
a game. Record the commit, host architecture, toolchain, exact command, guest
image, runtime distribution and result for each acceptance run. Missing Wine
artifacts, unavailable device hardware (including macOS, iOS and Android),
skipped or synthetic-only tests are **not tested**, not passes. Run the
platform-specific commands below and the paired i386 regression scenarios
before making a parity claim.

## Wine media distribution

Wine 11.0 builds with the patches in `tools/wine/patches`; each one's header
states the Windows behavior it restores. The Windows media modules run
in the guest, including the patched `msadp32.acm` driver and Wine Media reader
stream-name queries. The XAudio2 modules link FAudio with exact buffer
completion and refill scheduling for streaming voices. The host implements the Unix interfaces of winegstreamer
and winedmo through FFmpeg. GStreamer and Wine's
FFmpeg Unix modules are not needed. Build the host runner with `gpu,media`.

On an i386-capable Linux builder with MinGW and i386 FreeType development files,
run `tools/wine/build-media.sh SOURCE BUILD DIST STRIPPED_DIST`. It records the
scalar SSE flags, disabled configure dependencies, the PE-only media target,
patching of SOURCE, installation, debug stripping and the code identity tables
(`tools/wine/identity.py DIST STRIPPED_DIST`, which also runs alone on an
existing pair). An existing build only installs the modules the script lists;
compare checksums of the other installed binaries before and after. `DIST` holds
`usr/local`; the stripped runtime contains its `lib` and `share` directories.

Append `d3d10` to rebuild just the two patched D3D10 PE modules in a
configured Wine build and an existing pair of dists. This updates their
two identity tables. Use isolated output for verifying the graphics build.

Run `tools/wine/prefix-template.sh DIST/usr/local OUTPUT` on that builder, then
install `OUTPUT` at `share/hitode/prefix` in both distributions. The script runs
Wine's registration entry point for the media COM classes and filter mapper.

The media probes are `crates/adv-runtime/tests/probe/media_*.c`; their headers give
the compiler commands. Set `ADV_WINE_DIST` to the installation root and run
`cargo test --release -p adv-runtime --features gpu,media --test wine_media`.
Synthetic fixtures and their FFmpeg generation script live in
`crates/adv-runtime/tests/fixtures/media`; each committed clip is below 64 KiB.
Apple static FFmpeg builds enable VideoToolbox and its H.264, HEVC, MPEG-2 and
MPEG-4 accelerators. Android uses software decoding.

The MIDI output uses OxiSynth and the bundled MIT-licensed FluidR3Mono 2.312
bank. `vendor/fluidr3mono/FluidR3Mono_GM.sf3` is unchanged from MuseScore's
[v2.3.2 sound resources](https://github.com/musescore/MuseScore/tree/v2.3.2/share/sound),
SHA-256 `cfcd66d89e8386823400eca64934b14fbea7bf48ba1f00d21189af1262794ec2`.
Its notices are in `vendor/fluidr3mono/LICENSE`. The bundled bank needs no
runtime downloads or host MIDI setup. Once a device runs, synthesis runs on
its own thread, which the mixer wakes as its lead falls, and otherwise on the
execution owner; either feeds the shared PCM mixer with 80 ms of lead on device
playback time. Native WinMM
consumes wave headers and sequences MIDI streams independently of guest threads,
and native `dmsynth.dll` serves DirectMusic software synthesis through the same
bank and mixer. The authored `tests/probe/midi.c` and `tests/probe/dmusic.c` in
`adv-runtime` check WinMM, MIDI streams, MCI and DirectMusic. Run
`cargo test --release -p adv-runtime --test wine_midi --test wine_dmusic` with
`ADV_WINE_DIST` set.

### Wine64 loader components

On x86_64 Linux with MinGW, Flex and Bison, use
`tools/wine/build-ntdll64.sh WINE_SOURCE_ARCHIVE NEW_WORK_DIR` to build the
AMD64 PE and ELF ntdll pair against the same Wine 11.0 source pin. It uses a
fresh source tree without the i386 media patches and does not fetch inputs.
The outputs under `NEW_WORK_DIR/components` use Wine's architecture-specific
paths. This pair is for local loader checks, not a runnable Wine installation
or a substitute for the i386 distribution.

On an x86_64 Linux host,
`tools/wine/build-win64.sh WINE_SOURCE_ARCHIVE NEW_WORK_DIR DIST [JOBS]`
builds a Wine64 installation into an empty `DIST`. The recipe uses a fresh
tree without the i386 media patches. `DIST` receives `lib/wine/x86_64-windows`,
`lib/wine/x86_64-unix`, installed `share/wine` data when present, and, when
the build produces one, the Linux x86_64 `bin/wineserver`. The runtime server
runs in-process, so the external binary is inventory-only and is not required
to start a session. The result is the distribution `--wine` and
`ADV_WINE64_DIST` name. It does not replace the i386 player installation.

Before reporting success, the recipe checks for the AMD64 PE32+ `ntdll`,
`kernel32`, `kernelbase` and `win32u` modules and ELF64 `ntdll.so` and
`win32u.so`; when an external server is present it must also be an executable
ELF64 program. It writes the versioned
`share/hitode/win64-dist.json` manifest with the Wine source pin, guest
architecture, server host, and a sorted inventory of SHA-256 digests and
byte counts for the module directories, installed Wine data, and server.
Check a copied or unpacked local build without running any binaries:

```sh
python3 tools/wine/win64_dist.py verify DIST
```

Verification rejects missing, added, or changed files in that inventory,
links in the covered paths, and incorrect module architecture headers. It
checks the supplied manifest against the local bytes and source pin, not a
signature or independent proof of build provenance. For an older local
build without the versioned manifest, `python3 tools/wine/win64_dist.py
create DIST` checks and records its current bytes. This is a packaging
check, not a change to runtime admission or evidence that a game starts.

Use authored fixtures and license-verified open-source inputs, not proprietary
DLLs. The pinned Wine archive carries LGPL-2.1-or-later notices in LICENSE and
COPYING.LIB; its PE build also links Wine CRT and vendored musl and LibTomCrypt
components with their own notices. This local recipe does not redistribute the
outputs or its build tools. Before packaging any of the components, verify the
actual linked inputs and preserve their matching notices and source/build
materials as required by their licenses.

## Tests

```sh
cargo nextest run -p <crate>
python3 -m unittest discover -s tools/<folder>
```

- Every test run has a timeout, so a hang fails instead of running on. `cargo nextest run` kills a test after 5 minutes (`.config/nextest.toml`); install it with `brew install cargo-nextest` or `cargo install cargo-nextest --locked`. Under plain `cargo test`, on Unix hosts, `tools/test-timeout.sh` fails a whole test binary after 15 minutes (`ADV_TEST_LIMIT` seconds). Doctests run outside both.

- Run the tests of the crates you changed. The full workspace suite is for batched changes and baseline updates.
- `python3 tools/codec/png_reference.py` downloads checksum-pinned libpng sources
  and compiles unchanged row bodies with x86-32 clang under O1, O2 and Os. On
  AArch64, `cargo test -p adv-drv upstream_png -- --ignored` checks these public
  references through admission, native bridges and the guest interpreter.
- `python3 tools/codec/lz77_reference.py` builds pinned zlib 1.1.4's `zmemcpy`
  and an isolated `inflate_fast` copy loop. On AArch64, run
  `cargo test -p adv-drv upstream_zlib -- --ignored`. This checks forward copies,
  including overlapping matches; it does not establish whole-decoder coverage.
- Tests that need a game read it from `$ADV_SAMPLES`. They are ignored or skip when it is unset, so the default run needs no game files.
- Tests that run Wine read the stripped installation from `ADV_WINE_DIST`. Unset, they print `skipped` and pass, so such a run proves nothing about them: set it whenever a change can reach the Wine stack. Under CI (`CI` set) they fail instead; the merge checks fetch the pinned installation with `tools/release/fetch_wine.py OUT dist`. The DWARF layout tests also read the unstripped build beside it, `wine11-sse-dist`, and skip without it. Set, the installation must be complete, with its identity tables and prefix template, or the tests fail. They build their probes from `crates/*/tests/probe/*.c` with `tools/wine/probes.py`, which needs `i686-w64-mingw32-gcc` on `PATH`: each source names its outputs in `Build:` header lines, and a changed source is always rebuilt. Tests reach both only through `crates/adv-nt/tests/common/wine.rs`; `tools/check.py` rejects any other read.
- On AArch64 Linux or macOS, `tools/cpu/arm64-check.sh <ref>` runs the CPU suite once and judges it both normally and in strict mode. It rejects other hosts before changing the checkout, and a failed Cargo invocation cannot pass on a partial log. The `overall.summary` in the log directory records the final verdict and Cargo status.
- Media tests need the FFmpeg variables above: `cargo test -p adv-device --features media`.
- Direct3D 9 builds only with the `gpu` feature, so `cargo test -p adv-dx` skips it without a word: test it with `cargo test -p adv-dx --features gpu`. Test files pulled in with `include!` are outside `cargo fmt`; format them with `rustfmt --edition 2024 <file>`.
- The workspace suite builds the launcher, so it needs the FFmpeg variables too.
- The default suite must pass on every supported host, so any failure in it is real. A test that needs particular hardware, a GPU backend or an architecture states it with `required-features`, a `cfg` or `#[ignore = "reason"]`. A test that fails intermittently gets its cause fixed, not a retry.

Every pull request runs the workspace on Apple Silicon (`macos-15`), with
independent formatting and strict Clippy gates. Three parallel test groups cover
core/system crates, graphics/runtime crates, and the launcher/JIT helper/storage
plugin. New workspace members join the core/system group unless assigned to
another group. Tests use the development profile with optimization level 1 and
no debug information; third-party dependencies retain the optimized settings in
`Cargo.toml`.
Compilation and execution are separate steps, limited to 12 and 5 minutes, with
a 20-minute job limit. Artifacts contain verbose build logs and Cargo timings.
Media jobs reuse the pinned, decode-only FFmpeg build used by release packages;
its libraries are cached independently from Cargo.
The full DAC rate matrices run every Monday at 03:17 UTC or through the manual
`slow-tests` input. Master pushes populate caches for later pull requests.

Linux core and hardware acceptance checks use `ubuntu-24.04-arm`; release-mode
Apple Silicon acceptance is also a gate. Cargo caches are separated by job and
test group. Mac jobs use three workers; Linux jobs use four. The privacy scan runs on every PR.

The Vulkan backend and its stand-ins run on lavapipe with validation enabled on
`ubuntu-26.04-arm`. Its validation layers recognize `VK_KHR_load_store_op_none`;
Ubuntu 24.04's layers predate that extension. `VK_DRIVER_FILES` selects only
lavapipe's ICD, avoiding hardware driver discovery on the CPU runner.
Test output is uncaptured so a validation failure remains visible when its
callback aborts the process.

## Launcher

The launcher in `apps/adv-launcher` is a Tauri app with a Svelte front end. It builds with `media` on every platform, so it needs the FFmpeg variables.

```sh
pnpm --dir apps/adv-launcher install --frozen-lockfile
cd apps/adv-launcher
FFMPEG_DIR=<ffmpeg> LIBCLANG_PATH=<libclang dir> pnpm tauri dev
```

`pnpm check` runs the type check, and `pnpm tauri build` builds a release.

Set `ADV_WINE_DIST` to the complete stripped Wine installation, including its
prefix template and identity tables, when building a playable launcher. Cargo
generates one solid XZ archive with a file-length manifest and content identity, without storing host paths.
The player expands them once under its private application data before the first
game, on a background thread. macOS, iOS and Android use the same files and code;
source-only checks may omit the distribution, but game startup then reports the
missing build input.
When generating a mobile Cargo wrapper below, set `ADV_WINE_DIST` at that step;
the wrapper carries it through Xcode's restricted build environment.

Build local launcher packages with one command:

```sh
python3 tools/macos/package_launcher.py all                 # mac, ios and android
python3 tools/macos/package_launcher.py android --install   # build and install on the phone
```

- Name one or more of `mac`, `ios` and `android`, or `all`. Packages land in `target/package/<platform>/`: an ad hoc signed `Hitode.app`, a development signed `Hitode.ipa`, and an aligned `Hitode.apk` signed with the SDK debug key.
- Every input is checked before compiling. Unset `ADV_WINE_DIST` downloads the pinned Wine build into `target/wine` once. The tool refreshes the `build.py` wrapper for each platform so it carries Wine, sets `LIBCLANG_PATH`, uses `sccache` when installed and installs the launcher packages when missing.
- Android finds JDK 21, the SDK and the NDK the Gradle project names, from `JAVA_HOME`, `ANDROID_HOME` and `NDK_HOME` or their Homebrew locations. A development-signed iOS package needs `APPLE_DEVELOPMENT_TEAM`.
- `--install` uses the only connected device of each platform; `--install DEVICE` names it for one mobile platform.
- A debug-signed APK cannot update a release-signed install. `--side-by-side NAME` suffixes the application ID with `NAME`, so the APK installs as a separate app beside the release.
- `-- COMMAND` with one platform prepares the same environment and runs `COMMAND` in `apps/adv-launcher` instead of the standard build.

For a macOS release, run `python3 tools/macos/build.py --ffmpeg-only`, then put its printed wrapper folder first on `PATH` and run `pnpm tauri build --target aarch64-apple-darwin --bundles app,dmg`. The wrapper selects the static FFmpeg, remaps build paths and strips release debug records. Preserve a separate dSYM when needed, and run `strip -x` on the bundled executable before its final signature to remove local symbols. The bundle is signed ad hoc with Hardened Runtime and only the `allow-jit` entitlement. The version comes from `package.json`, and must match the Cargo workspace version.

## Native GPU tests

Run `python3 tools/gpu_test.py host` for the Metal or Vulkan conformance suites.
Run `python3 tools/gpu_test.py android --suite adv-dx:adv_dx generated_fixed_shader_matches_cpu_pixels_and_damage`
for the fixed-function shader comparison on the selected Android device. Set
`ANDROID_NDK_HOME` to the NDK and use `ANDROID_SERIAL` when selecting among devices.

## macOS release package

The release links a decode-only FFmpeg statically, so the app bundle carries no third-party dylibs.

```sh
python3 tools/macos/build.py
python3 tools/macos/package.py
```

- `build.py` downloads the FFmpeg source pinned in `tools/macos/ffmpeg.json`, checks its SHA-256 and builds only the listed demuxers, decoders and parsers. It writes `target/macos/adv-run` and `build.json`, with the log under `target/scratch/macos-package/`.
- `package.py` writes `target/macos/ADV.app`, or another new folder under `target` given with `--output`. It checks the load commands and the build record, signs with Hardened Runtime and the `allow-jit` entitlement only, and adds licenses, source locations and checksums.
- The default signature is ad hoc. For distribution, set `ADV_CODESIGN_IDENTITY` to a Developer ID and pass `--notary-profile` with a notarytool profile stored in the keychain. Keep both out of the repository.
- To add a format, update `ffmpeg.json` and the decode tests together. Release builds never fall back to Homebrew libraries.
- `python3 -m unittest discover -s tools/macos` tests the scripts without building FFmpeg.

The runner inside the bundle takes the usual arguments:

```sh
target/macos/ADV.app/Contents/MacOS/adv-run --wine <distribution> --audio \
  --data-dir target/investigations/<topic>/data "$ADV_SAMPLES/<game>/<game>.exe"
```

## Android launcher

The Android app is the launcher built for Android. It needs Android SDK platform and build tools 36, NDK r28c or newer, JDK 21 and the `aarch64-linux-android` Rust target, with `JAVA_HOME`, `ANDROID_HOME` and `NDK_HOME` set. Like the iOS app, it links a decode-only static FFmpeg built from `ffmpeg.json`.

```sh
python3 tools/macos/package_launcher.py android
```

- `build.py --android` writes a `cargo` wrapper into `target/android-ffmpeg/bin` that sets `FFMPEG_DIR` and points bindgen at the NDK headers.

- The wrapper strips symbols and line tables from release binaries by default (override with `CARGO_PROFILE_RELEASE_STRIP=none` when keeping an unstripped Android library for `hitode_debug.py --adb`). Release workflow builds also enable fat LTO with one codegen unit while keeping execution, NT, graphics and media crates at `opt-level = 3`. The release APK is `src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk`. Sign it with `apksigner` and a keystore kept outside the repository, since `cargo clean` empties `target/`. Keep that keystore: only the same key can update an installed copy without losing its library and saves.
- `--debug` builds a debuggable APK signed with the SDK debug key. Its native code is unoptimized, so use it for startup and lifecycle checks, not gameplay.
- Gradle packages the Wine archive generated by Cargo as a stored asset and deflates the General MIDI bank. The app maps Wine directly from the APK and reads the bank through Android's asset manager. Other platforms embed the payloads in the binary.
- `python3 tools/android/check-apk.py <apk>` checks 16 KiB ELF and ZIP alignment and verifies the compression method of each payload.
- `tools/android/run-cpu-tests.ps1` runs the CPU tests on a device through adb. [tools/android/README.md](../tools/android/README.md) covers its options.

Install and start the app:

```sh
adb install -r <signed apk>
adb shell am start -W -n org.hitode.launcher/.MainActivity
```

In the app, import a complete game folder, choose its `.exe` and code page, and tap the entry to start. The source folder is not modified.

## iOS launcher

The iOS app links a decode-only static FFmpeg built for iPhone arm64 from the same `ffmpeg.json` as the macOS release.

```sh
APPLE_DEVELOPMENT_TEAM=<team> python3 tools/macos/package_launcher.py ios
```

- Tauri's Xcode build passes only `HOME` and `PATH` on to Cargo, so `FFMPEG_DIR` cannot be set directly. `build.py --ios` writes a `cargo` wrapper into `target/ios-ffmpeg/bin` that sets it and strips release debug records. Both iOS executables also strip linker debug records on export.
- The IPA is `src-tauri/gen/apple/build/arm64/Hitode.ipa`. Install it with `xcrun devicectl device install app --device <udid> <ipa>`.
- Select game folders through Files to read them at their original locations, including outside the app's container. Directory access is restored from bookmarks after relaunch, and cloud files are downloaded before discovery and game launch. Games already in Documents through Finder or `devicectl device copy to --domain-type appDataContainer` are also read in place. Saves and registry stay in the app's private data directory.
- The AppIcon images are not committed. `python3 apps/adv-launcher/scripts/icons.py` writes them to `src-tauri/icons/ios/`; the Xcode build copies them into `gen/apple/Assets.xcassets/AppIcon.appiconset/` and fails when they are missing.

For TrollStore, install `ldid` (for example with `brew install ldid`) and run `python3 tools/macos/package_launcher.py ios --trollstore`. This writes `target/package/ios/Hitode-TrollStore.ipa` with `get-task-allow` and extended virtual addressing on the main executable and needs no Apple signing team. Install and launch it with JIT from TrollStore.

## AMD64 JIT differential tests and benchmarks

On x86-64 Linux with `aarch64-linux-gnu-gcc` and `qemu-aarch64`, run the unified
AMD64 differential and runtime suites against the reference interpreter and
legacy `RegisterJit`:

```sh
export QEMU_LD_PREFIX=/usr/aarch64-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64

cargo test --locked --target aarch64-unknown-linux-gnu -p adv-cpu-a64 --test amd64_differential
cargo test --locked --target aarch64-unknown-linux-gnu -p adv-cpu-a64 --lib -- amd64
cargo test --locked --target aarch64-unknown-linux-gnu -p adv-runtime --lib -- win64::tests::jit_
```

On native Linux ARM64 (4 KiB host pages) or Apple Silicon macOS (16 KiB host
pages), drop `--target` and run the same suites plus release benchmarks:

```sh
cargo test --locked -p adv-cpu-a64 --test amd64_differential
cargo test --locked -p adv-cpu-a64 --lib -- amd64
cargo test --locked -p adv-runtime --lib -- win64::tests::jit_
cargo run --locked --release -p adv-cpu --example amd64_bench
cargo run --locked --release -p adv-cpu --example engine_bench
```

Set `ADV_AMD64_BENCH_SCALE` (percentage, default `100`) and
`ADV_AMD64_BENCH_WORKLOADS` (comma-separated names) to scope `amd64_bench`.
The `memory_span` workload copies four adjacent qwords per iteration.
Run `memory_window` for the same operations with contiguous backing.
The Win64 JIT tries to reserve the low 16 GiB on 64-bit Unix hosts.
Fresh mappings use demand-zero pages. Remapped pages are cleared before reuse.
A permission byte per 4 KiB guest page keeps read-only and watched pages
distinct even on hosts with larger pages. High addresses and failed
reservations retain the sparse path. Compare translated code bytes and
memory slow paths alongside hot median time.
The Wine64 surface adapter borrows contiguous readable rows from the same
window. Bulk writes check every page first. A watched destination goes
through the regular write path for code invalidation.

For Wine64 runs, `HITODE_WIN64_PROFILE=1` enables per-second timing and
a final JIT summary. Each interval reports execution-thread compilation
and installation time inside the JIT total. Background SSA work runs in
parallel and does not count toward that time.
`[win64-pacing]` measures wall time between consecutive guest presents
observed by the scheduler. It excludes startup before the first present,
serial resets and gaps in the sequence. It includes idle time and does
not measure display refresh. Percentiles use the most recent 4096
intervals in the reporting period. The count of intervals at least 50 ms
long and the maximum cover the entire period. The breakdown after the
maximum is for that interval alone. Compilation is included in JIT time
and upload measures D3D9 UpdateTexture calls.
`blend_iters` counts packed byte interpolation iterations completed by NEON.
`parallel_blend_iters` counts the subset submitted for parallel execution,
not the number of physical cores used. `batched_rows` counts complete rows
whose loop control was handled by the dispatcher. Tier percentages and
hotspots weight admitted visits by guest block length, including direct
links and loop iterations. A fault
or a skipped arm can reduce the actual work. Use the retirement counter
for exact work. `joined_regions` counts compiled loops and vector blocks
with an internal forward branch. `joined_visits` counts admitted visits to
these regions, including paths that exit at the first branch.
`body` measures generated bytes before out-of-line stubs, including the
profiling probe and exit code. `spill_slots` counts stack slots allocated
for spills. `mem` counts static accesses. Entries into host thunks are
counted separately from missed links.
Compare matching scene intervals and repeat timing runs with profiling off
when measuring end-to-end latency.

On an AArch64 host, compare both execution engines on identical 1280×720
SSE2 inputs. The `sse2-branch` case adds a short alternating path to
`sse2-constant` without changing the pixels. The `sse2-exits` case adds two
forward exits around the vector arithmetic. Each result reports the
median of 21 frames after 49 warmup frames. The benchmark verifies the
Win32 output against scalar arithmetic and the AMD64 output against Win32.

```sh
cargo run --locked --release -p adv-cpu-a64 --example pixel_bench
```

Check Win32 code generation stability on the host with:

```sh
cargo test --locked -p adv-cpu-a64 --lib -- translation_words_match_baseline
```

## Local output

Before distribution, run `python3 tools/privacy/scan.py --artifacts <app> <apk> <ipa> <licenses.zip>`.
This scans binary contents and nested archives for local build paths; mount a DMG and pass its mounted directory too.
Release Cargo wrappers and JIT helper builds remap checkout and toolchain paths, including when Xcode invokes Cargo directly. The storage plugin's Swift source uses a stable source location for runtime diagnostics.

Build and run output stays under the ignored `target/` folder. Each worktree uses its own `target`, so builds do not wait on each other's Cargo lock or replace a binary another run is using. [investigation.md](investigation.md) describes where runs and analysis output go.
