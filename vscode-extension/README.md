# Phar Lap ETS Debugger for VS Code

This Windows extension provides source-level debugging for Phar Lap ETS targets.
It bundles the open debugger adapter and x86 bridge helper, but it deliberately
does not contain the Phar Lap ETS DLLs. Those vendor files remain installed on
the developer machine and are licensed/distributed by the original vendor.
The extension must never be published with vendor DLLs, headers or other ETS SDK
files added to its `runtime` directory.
Recovery journals, temporary image snapshots and adapter state are written under
VS Code's persistent extension storage rather than the installed VSIX directory.
Keep that storage when an interrupted operation is under investigation.

## Packaging and later Visual Studio 2019 support

Run `npm run package` in `vscode-extension`. Its prepare step copies only
`EtsConfigHost.exe`, `ets_dap.py` and `ets_debug.py` into the VSIX runtime.
Vendor DLLs and application executables are excluded by construction. Keep the
resulting VSIX versioned and publish its checksum with the release.

VS Code uses the Debug Adapter Protocol. A Visual Studio 2019 extension would
ideally retain the same Python/native bridge and add a Visual Studio host/UI
adapter for Concord/MI-style debugger requests rather than reimplementing target
protocol, symbols, breakpoints or recovery. This is a separate frontend
milestone: DAP services can ship first, then VS2019 threading, configuration and
UI are added against that stable backend.

## Requirements and first-time setup

1. Install 32-bit Python 3 or a Python 3 executable compatible with the packaged
   32-bit helper.
2. Install the Phar Lap ETS/VS development tools locally. The vendor directory
   normally contains `etsreg.dll`, `rdilib32.dll`, `hstcom32.dll`, `etsdebug.dll`
   and their companion files.
3. Run **ETS: Configure local dependencies** from the Command Palette. Select the
   vendor `bin` directory and, if needed, the Python executable. These values are
   stored as VS Code settings and do not belong in source control.
4. Open the target's source/build workspace. ETS debugger configurations are
   offered when the workspace contains a `.mak` file with Phar Lap/ETS markers
   such as `386link`, `linkloc`, `dilintf.h` or an ETS include path.
5. Add a launch configuration, provide the target executable with NB11 symbols,
   map its recorded source path to the opened workspace and select its COM port.

Use one **ETS: Launch and debug** profile. The original vendor loader compares
the selected local image with the running target and presents its normal
mismatch/download choice. A separate forced-download profile is still available
for recovery/testing, but it is not the normal workflow.

## Set up an attach configuration

1. Install the VSIX in Windows VS Code and open the **source folder** you want
   to browse. The extension does not edit its `launch.json` on activation.
2. In **Run and Debug** (Ctrl+Shift+D), explicitly choose **create a
   launch.json file**, select the source workspace folder if asked, then choose
   **Phar Lap ETS debugger**. VS Code offers two attach configurations
   and one normal vendor-launch configuration. For an existing `launch.json`, use **Add Configuration...**
   and choose an ETS snippet instead. These actions change that workspace's
   `launch.json`; do not use them in a project you must not modify. Opening a
   separate source workspace or an authorized copy is an alternative.
3. In the configuration you plan to use, replace every `EDIT_ME`:
   - `image`: absolute path to the **local** executable with NB11 symbols that
     corresponds to the stopped target; it need not be inside the workspace.
   - `sourceFileMap`: replace the key with the absolute source directory
     recorded in the image's symbols. The value `${workspaceFolder}` maps it to
     the opened source folder; change the value if the matching source is in a
     subdirectory. Remove the entire property if no mapping is needed. Use
     JSON-escaped backslashes in Windows paths, e.g.
     `"C:\\build\\source": "${workspaceFolder}"`.
   - `port`: confirm the authorized debugger port; COM1–COM4 and LPT1–LPT3
     are accepted, and the example shows COM4 rather than an automatically
     discovered port. LPT requires a compatible vendor I/O driver and has
     only been offline-probed; actual LPT/driver operation is unverified.
     Set `ets.pythonPath` instead of editing each launch configuration when the
     Python executable is not on PATH. `ets.bridgeDirectory` is an advanced
     development override; normal users should use the bundled runtime.
4. Save the file, select **ETS: Inspect stopped target** in the Run and Debug
   dropdown, and press F5 only after coordinating target ownership. It opens a
   debugger connection on the selected COM or LPT port to an already stopped
   target. LPT requires a compatible vendor I/O driver and has only been
   offline-probed; actual LPT/driver operation is unverified. For execution,
   explicitly select **ETS: Bounded debug (runs target)** instead; it can run
   the target and temporarily change target code.

The examples cannot attach until their placeholders are edited or the example
mapping is removed. For compatibility, existing ETS configurations may omit
`image` and `port`: the adapter now refuses to infer an application image or
port. Specify both explicitly and confirm target ownership before attaching. A blank F5 configuration is not converted into an
automatic attach. Neither mode downloads or restarts an application.

## Build and download with F5

For normal use, select **ETS: Launch and debug**, set the target image and a
COM1–COM4 port, and optionally add `preLaunchTask` for a local no-deploy build.
The vendor dialog controls whether an existing target remains in place or a
changed image is downloaded. A forced-download configuration remains useful for
explicit recovery scenarios but requires the same modal VS Code confirmation.
`"request": "launch"` requires an explicit `"download": true` or `false`.
True requires `boundedDebug` and modal confirmation before replacing target
memory. False uses stopped-target attach without resetting or downloading;
ordinary attach configurations never download.

After the build, the adapter reads fresh image/symbol data. The helper loads
a hash-bound, locked image snapshot and verifies writes and initialized
sections. It supports ETS images with an unconditional entry jump, traces
only that jump, and stops before application initialization. Full read-back
verification uses one complete readback after transferring initialized sections,
with expected-byte complement poisoning to detect omitted replies. Every memory
write retains one immediately checked readback. Item and register writes retain
double checks. Bulk traffic is three payload passes rather than five.
Transfer and readback timings are reported in the Debug Console (40-minute startup
timeout). After VS Code finishes sending breakpoints, a `boundedDebug` launch
automatically runs through verified slices to the first encountered breakpoint,
exception or Pause. `launch` with `download:false` does the same without resetting
or downloading. Use `stopOnEntry:true` to stop initially instead. Ordinary `attach`
remains stopped until Continue.

`downloadVerification: "transport"` with `download: true` opts in to fast,
original-loader-style transfer without bulk memory readbacks. Transport replies,
item/register checks, snapshot identity and entry-stop safeguards remain enforced.
The confirmation warns that silent RAM corruption can go undetected. This is not
a fully verified image download; `full` remains the default.
Vendor serial packet CRC checking remains active in both modes.

A minimal image download was verified on COM4; arbitrary images and LPT
download are not supported or established. Interrupted/uncertain transfers
retain `EtsPendingDownload.bin` and a snapshot and block further access.
VS Code reports a pending recovery record before starting an attach or download.
Preserve the record and snapshot and inspect/reset the target; no automatic
recovery or retry is provided. See the bridge README's interrupted-download
procedure before archiving the evidence and retrying. Rebooting discards the
running application. A rebuilt local executable is never silently substituted into
an attached running application without a restart or download.
Historical transport validation showed that a large application image can take
several minutes and should not be reloaded casually. A transport-only COM4 transfer took 347.094 seconds
for 2,911,504 acknowledged bytes. CLI checks confirmed application initialization,
`main`/`SRamIdle` breakpoints, instruction steps with TF restored, and readable
pointer locals. A subsequent graphical COM4 F5 transport-mode test transferred
the same initialized-byte count in 346.812 seconds and stopped automatically at
the preconfigured source breakpoint. Moving that breakpoint, Run to Cursor,
Set Next Statement, stack/locals inspection,
integer-local editing/restoration (2 to 3 to 2), and hexadecimal viewing of `&i`
passed. The test breakpoint was disabled and the application left running.
These tests do not establish whole-image RAM integrity or general image compatibility.

The `inspectStopped` configuration inspects an already stopped target.
While stopped, use **ETS: Run to Cursor** in the editor context menu or Command
Palette to run to the selected executable line without removing user breakpoints.
Other configured breakpoints remain active and can stop first. Breakpoint
changes while stopped are applied on Continue. Changes during execution are
queued until the next confirmed slice boundary, then automatically armed for
the next Continue slice; they can be missed before that boundary. A verified
location does not mean that target bytes are currently patched.

**ETS: Set Next Statement** requires `enableSetNextStatement:true` in
`boundedDebug` and explicit confirmation. It changes EIP without executing
intervening code. It is restricted to a verified 400-byte straight-line window
within the current validated function/frame; calls, branches, stack/frame changes,
unsupported instructions and prologues/epilogues are refused. A durable `ETSJ`
journal protects the register write; uncertain outcomes block further execution
and require manual inspection, not INT3 recovery.

For a variable with a memory reference, use VS Code's **View Binary Data** action
to open a hexadecimal memory viewer. The adapter accepts zero-byte viewer probes
without target I/O and reads up to 64 KiB, split into 400-byte vendor transfers;
short transfers fail explicitly.

For no-download `boundedDebug`, `"emptyStartup": true` opts in to replying to
startup callbacks with an empty command line and environment. Use it only when
that is appropriate for the target; responses modify target memory. Download
sessions use the empty startup data supplied to the loader. Other callbacks
remain unsupported.
The experimental `boundedDebug` configuration additionally supports unconditional
source, function and instruction breakpoints at up to 16 distinct nonadjacent sites
(`ets_debug.BREAKPOINT_MAX_COUNT`), bounded line/instruction step-in, and five-second
bounded continue. Experimental line/instruction step-over (`next`) is
not normal full step-over. A live direct DAP instruction step-over of an
idle-loop NOP advanced one instruction with TF clear. Graphical source step-in
between two valid adjacent source lines succeeded; step-over paused before an
indirect API call after executing argument preparation. Step-in reached the
API routine without source. Subsequent live F10 trials with two enabled
breakpoints advanced from line 156 to line 159 and then line 172. It single-steps only a
conservative set of instructions. Unprefixed direct near calls with verified
EBP frames and unprefixed `FF /2` near indirect calls use a journaled temporary
return breakpoint and thread and EBP-frame checks, allowing nested calls to run.
Direct calls without a verified EBP frame retain bounded instruction stepping.
Another thread or frame hitting a temporary return site causes a pause, as does
a 30-second call scheduling limit. Pause is observed
between bounded execution slices; a slice can exceed its budget while waiting
for the monitor or watchdog. Common unprefixed two-byte integer instructions
including `movzx`, `movsx`, `imul` and `setcc` are single-stepped as ordinary
instructions. Direct branches use vendor-backed instruction stepping after the
current instruction is checked against file-backed executable code; the
resulting destination is checked. Far calls, unsupported branches, prefixes and
ambiguous instructions are refused or cause a pause; nested calls in the
instruction-stepping fallback are unsupported.
With user breakpoints, supported instruction steps temporarily mask maskable
interrupts, then restore and verify the interrupt and trap flags; non-maskable
interrupts and synchronous exceptions are not excluded. During a return-breakpoint
wait, the return site and user breakpoints are armed together.
A refused later instruction reports that earlier
instructions may have executed. Pause takes effect between confirmed instruction
steps. Outside that wait, it also pauses at a 64-instruction or
scheduling limit (30 seconds with user breakpoints, five seconds without),
though an individual step can exceed that time
while waiting for the monitor or watchdog. Unsupported monitor events, thread
changes during single-stepping, and wrong return-site hits stop the operation
rather than reporting a completed step. Single-thread execution is not supported.

Memory editing is experimental. One live direct DAP test changed and restored
four bytes below the stopped idle thread's stack pointer without execution.
A live VS Code extension-host test also changed and restored one integer local;
array-element and structure-member edits remain offline-tested only. It is disabled by default
and forbidden in `inspectStopped`. In `boundedDebug`, explicitly set
`enableMemoryWrites: true`. Raw writes additionally require `memoryWriteRanges`,
for example `[{"start":"0x00480000","end":"0x00480100"}]` (inclusive start,
exclusive end); the example is not a recommendation for any target. One range
must cover the entire 1–400 byte write. Executable-section overlaps and pending
breakpoint journals are refused. Non-const integer/bool scalar locals, supported
fixed-array elements and direct structure members in the current valid frame
support `setVariable`. Qualified arrays, structures or members, and structures
containing qualified members, are refused. Plain `char`, pointers, floats, enums,
registers and expressions are not writable. Writes invalidate frame references
and notify clients that advertise DAP invalidation support; VS Code stack refresh
was tested with the simulated backend. Writes can change application behavior.
The helper writes once and checks two differently initialized
1024-byte readback buffers; short, inconsistent or failed verification or a
changed context makes the outcome unconfirmed and blocks further operations.
There is no automatic retry or rollback. Allowlisted volatile memory or device
registers may have side effects even when read; use only known-safe ranges.

Experimental step-out requires a validated EBP frame and arms a journaled
return breakpoint alongside configured user breakpoints. User hits take
precedence, including at the return site. When starting on a user breakpoint,
it first performs an interrupt-masked instruction step; non-maskable interrupts
and synchronous exceptions are not excluded. The combined sites must satisfy
the existing count and nonadjacency limits. A graphical
COM4 test from a long-running thread stopped at the watchdog boundary without
returning; a completed step-out, including with user breakpoints, has only been
tested with a simulated backend.
A direct DAP test on COM4 installed two instruction
breakpoints, hit one, and verified both 64-byte code windows restored, TF clear,
and no pending journal. Recovery after interruption and the other hit site remain
offline-tested only; this does not establish general multi-site reliability.
An interrupted or unconfirmed instruction step retains a durable marker that
blocks execution and writes. Automatic trap- and interrupt-flag recovery is unavailable;
preserve the marker and independently inspect the target. One normal COM4
instruction step completed with TF clear and the marker removed; interruption
handling is offline-tested only.
Source breakpoint requests replace only that source; function
and instruction requests replace their own category. Same-address aliases share
one site and survive removal of other aliases. Excess sites, adjacent addresses
(one byte apart), ambiguous lines, conditional/hit-count breakpoints and logpoints
are unverified. Continue validates every site against the image before execution,
uses the backend's actual hit address and stopped event thread, and safely steps
past a previous hit before rearming. Other hits, monitor events, watchdogs and
thread changes during that step are not hidden by another continue. During that
single-step, all configured sites are temporarily unarmed, so another thread
can pass a configured breakpoint. All-thread breakpoint fidelity is not
guaranteed. Line and
instruction step-in check all sites on the event thread, but cannot guarantee
other-thread hits while stepping. Zero/one site retains the single-site backend
path. Set `continueUntilPause: true` in `boundedDebug` to keep Continue running
across verified five-second slices until Pause, disconnect, a breakpoint or an
exception. The default remains a single bounded run. Pause waits for the current
slice's confirmed stop; verification and transport add to the five-second bound.
Slices briefly stop the target and restore/rearm breakpoints, so this is not
uninterrupted execution. Failure never automatically resumes. In `boundedDebug`,
**Restart** explicitly resets the target and reloads the current image from disk;
there is no second confirmation dialog and `preLaunchTask` is not rerun. It waits
for an active slice and breakpoint restoration, then resends breakpoints. It uses
the launch's `stopOnEntry` and `downloadVerification` settings; attach defaults
to running after configuration with full read-back verification. Failures are
reported in the Debug Console and terminate the session; preserve any recovery
record and snapshot. A live restart transferred the image but failed full
verification at `0x00300000`; startup was not attempted. Restart without
retransferring the image has not been established. Restart is unavailable in
`inspectStopped` and on LPT. Only COM4 has been
verified with a live target. COM1–COM4 and LPT1–LPT3 settings have been
offline-probed; no LPT device or driver has been tested. LPT operation requires
a compatible vendor I/O driver and remains unverified.
Line step-in is implemented by repeated instruction steps. One source
breakpoint and line step have also been verified using a direct DAP client
on the standalone target. A graphical VS Code smoke test passed with the
simulated bridge, and isolated VS Code extension-host tests passed against
both the simulator and the real COM4 target. The live test programmatically
used an authorized target workspace configuration, hit one of two instruction
breakpoints, stepped an idle NOP, hit a source breakpoint and stepped a line;
manual graphical F5 testing with the real target remains unverified.
Watch and hover support a simple in-scope local name or a constant index into
a supported local array, or one direct member of a supported stack structure,
in a validated EBP-walked frame; supported aggregate locals can be expanded in
Watch (offline-tested), and raw values may be uninitialized.
`&local`, `&local[index]`, and `&local.member` return flat
addresses of an unambiguous, in-scope, known-size local or supported array
element or structure member wholly inside the bounded stack window without
reading its value. A live read-only DAP inspection resolved `&hHandles[1]`;
structure-member addresses are offline-tested only. They do not dereference or
write memory.
Watch and hover also support `*pointer`, `pointer[index]`, `&pointer[index]`,
`pointer->member` and `&pointer->member` for flat pointer locals and supported scalar or pointer
targets or direct members with a fully understood CodeView layout. These
expressions are offline-tested only. Unqualified members resolve through an
in-scope `this` pointer when no local shadows them. They read the pointer and, except for
address-of expressions, the pointed-to memory. Pointer indices must be constant
and nonnegative; their allocation bounds are not known. Invalid or uninitialized pointers
can address memory-mapped hardware with read side effects; hover may perform
these reads automatically. Null pointers and unsupported layouts are rejected.
The conservative stack walk validates EBP links and return locations and
reports its stop reason in the Debug Console. Unknown, optimized/FPO and
prologue/epilogue contexts are not unwound; valid unusual frames may be
omitted. Image verification is sampled, not proof of stack correctness.
The bounded window is not an authenticated stack allocation or exact frame extent.
Locals can expand fixed-size stack arrays of up to 128 scalar or flat-pointer
elements; offline tests and a read-only direct DAP inspection verified the
three-element `hHandles` display on the stopped target. Array expansion has
not been tested in a graphical VS Code session. Simple stack-resident
structures with fully understood scalar/pointer fields can also be expanded
(offline-tested only); class expansion and complex layouts remain unsupported.

Optional `sourceFileMap` maps absolute symbol source directories to local
checkout directories for both stack frames and source breakpoints. Entries
must not overlap; mapped source is not authenticated against the image.
Python 3, the locally installed vendor DLLs and the native helper are
required. See the project README for build instructions, known limitations,
recovery procedures and bench safety requirements.
Image verification uses five code samples selected from the chosen executable,
not application-specific function names. It is not a whole-image identity check.

Connecting this extension opens a debugger connection on the selected port.
Coordinate target ownership before use. `boundedDebug` runs the target and
temporarily modifies target code; it is not read-only.
