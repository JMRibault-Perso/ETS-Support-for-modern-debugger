# ETS debug bridge

## License and project scope

The original bridge, adapter, and extension code in this repository is licensed
under the [MIT License](LICENSE). This does not license or redistribute Phar Lap
ETS vendor binaries, SDK headers, target applications, or third-party
documentation. Users must supply an authorized local ETS installation and
their own target/source files.

See [CONTRIBUTING.md](CONTRIBUTING.md) before submitting reproductions or
hardware results, and [SECURITY.md](SECURITY.md) for private vulnerability
reporting and debugger-safety expectations.

This independent project uses the installed 32-bit Phar Lap ETS host DLLs to
debug an existing target or explicitly download a replacement image. It does not
modify vendor DLLs or register the VS6 add-in globally. Building RTSYS is a
separate opt-in, no-deploy workspace task. The existing
`ets_debug.py` command-line debugger is documented in the debugger sections
of `..\pharlap-diagnostic-investigation.md`.

See [VENDOR_API.md](VENDOR_API.md) for the `etsdebug.dll` export inventory,
current coverage and prioritized gaps.

## Experimental VS Code integration

The distributable 0.2.0 VSIX is self-contained apart from Python 3 and the
locally installed Phar Lap ETS vendor files. Use **ETS: Configure local
dependencies** to select the vendor `bin` directory. It bundles the helper and
adapter, stores recovery records in VS Code extension storage, and offers ETS
launch configurations only in workspaces containing a recognized Phar Lap/ETS
makefile. The package contains no vendor DLLs or application-specific paths.
See [vscode-extension/README.md](vscode-extension/README.md) for installation,
configuration, licensing boundaries, troubleshooting and the later Visual
Studio 2019 plan.

`vscode-extension` and `ets_dap.py` are an early, experimental DAP slice.
They are offline-tested with mock sessions. A live DAP protocol test against
the authorized standalone ETS target verified instruction stepping, an
instruction breakpoint, one source breakpoint and a source-line step. A VS Code
graphical smoke test using the simulated bridge also passed. An isolated VS Code
extension-host test attached to the real target, hit one of two instruction
breakpoints and stepped one instruction. A later graphical no-download attach
to initialized RTSYS displayed the `SRamIdle` source frame and pointer locals,
then resumed with Continue. A subsequent graphical F5 transport-mode download
stopped at a preconfigured source breakpoint; moving the breakpoint, both cursor
operations, stack/locals inspection, integer editing/restoration and hexadecimal
memory viewing passed on that observed path. Explicit build/download launch configurations
are now available, with the limitations below. When connected, they expose
the stopped event thread, bounded EBP stack, source locations, registers,
bounded flat data memory reads, and supported scalar/pointer locals through
the existing bridge. Fixed-size stack arrays of up to 128 scalar or flat-pointer
elements can be expanded in Locals, including paged requests. Array elements
are raw values and can be uninitialized; array expansion does not dereference pointers.
Simple stack-resident structures with up to 128 scalar or flat-pointer members
can also be expanded when the entire NB11 field list is understood and all
members fit within the validated stack object. This structure support is
offline-tested only. Inheritance, methods, nested aggregates, bitfields and
other unrecognized layouts remain unavailable rather than being guessed.
Array expansion is covered by offline tests and a read-only live DAP inspection
of `CSRam::SRamEventThread` at `Sram.cpp:156`, where `hHandles` displayed as
three raw `void *` slots. This does not establish that the slot values are
valid or initialized. The original source on disk
is not authenticated as build-time source; locals may be uninitialized and
other threads are not enumerated. The vendor backend exports
`dbg_get_first_thread` and thread-name/priority requests, but its installed
command header exposes no next-thread operation, so complete enumeration has
not been established. Locals in EBP-walked caller frames use the
return address and validated frame pointer; optimized/FPO frames are not unwound.
The offline-tested walk accepts only CodeView procedures marked non-FPO with a
supported EBP prologue and an instruction in the debug-frame range. It validates
caller EBP links and return locations before displaying them, and reports why
the walk stopped in the Debug Console without adding a synthetic frame.
This is conservative, not proof of a correct stack; target image verification
is sampled and unusual valid frames may be omitted. Stack windows are bounds,
not authenticated per-thread stack allocations or exact per-frame extents.
Target image matching uses the entry point and four distinct CodeView procedure
starts selected across the first executable code section, not a whole-image
comparison. It requires four non-overlapping procedure samples and 64
file-backed bytes at each site. This selection is not tied to RTSYS function
names. A live COM4 inspection matched these five samples.
Watch and hover evaluation support an in-scope scalar, pointer or expandable
supported array or structure local, a supported local array with a constant
nonnegative index, or one direct member of a supported stack structure, in a
valid EBP-walked frame. Aggregate watches are offline-tested. The
offline-tested `&local`, `&local[index]`, and `&local.member` expressions return
flat addresses for an unambiguous, in-scope, known-size stack local or supported
array element or structure member wholly inside the bounded frame window,
without reading its value. A live read-only DAP inspection resolved
`&hHandles[1]`; structure-member addresses are offline-tested only. These
address-of expressions do not dereference or write memory.
Watch and hover also support `*pointer`, `pointer[index]`, `&pointer[index]`,
`pointer->member` and `&pointer->member` for in-scope flat pointer locals and supported scalar or
pointer targets or direct members with a fully understood CodeView layout.
An unqualified member name, including in an address expression, resolves
through an in-scope `this` pointer when no local shadows it.
These expressions are offline-tested only. They read the pointer value and,
except for address-of expressions, the pointed-to memory. Pointer indices must be
constant and nonnegative; their allocation bounds are not known. A bad or uninitialized
pointer can address invalid memory or memory-mapped hardware with read side
effects; hover evaluation can perform these reads automatically. Null pointers,
unsupported layouts and short reads are reported as errors. No writes occur.
The displayed value is raw and may be uninitialized;
general C++ expressions, side effects and nested members
are not evaluated.

### Build, download, or attach

The **ETS: Vendor process and debug RTSYS (COM4)** configuration uses the
original `etsdebug.dll` `dbg_load` entry point and the vendor no-download
dialog. The **ETS: Vendor download and debug RTSYS (COM4)** configuration uses
the same vendor loader with its normal download dialog. Both keep
the existing VS Code source, breakpoint, stack, locals and memory debugger
features active in one persistent adapter session. The vendor workflow uses
the normal vendor backend initialization, so `dbg_load` takes its original ETS
signature and target-load path. The existing tested DAP Continue operation then
calls `dbg_go1` from the selected event thread to
execute RTSYS, stopping at configured breakpoints or Pause. Restart in a vendor session
repeats the vendor no-download launch instead of invoking the custom loader.

Open `RTSYS.code-workspace` and select **ETS: Build, download and debug RTSYS
(COM4)** to run the explicit no-deploy build task before launching. The extension
requires modal reset/download confirmation. The adapter reads the image and NB11
symbols fresh after the build; the native helper checks its SHA256 and loads a
locked, flushed snapshot, preventing a concurrent rebuild from changing the
downloaded bytes. It checks every write acknowledgement and verifies all
initialized file-backed sections in one complete readback, excluding the vendor's
special `.debug` section. Reads are poisoned with the complement of each expected
byte at the transport boundary so missing payload bytes cannot pass verification.
Every memory write also retains one immediately checked readback; item and register
writes retain their independent double checks.
This reduces bulk serial traffic from five payload passes to three without running
unverified code. Only supported ETS images beginning with an
unconditional entry jump are accepted. It executes that one jump and requires
the expected genuine debug stop, unchanged registers and TF clear; it does not
run application initialization inside the loader. A `boundedDebug` launch waits
for VS Code's breakpoint configuration, then automatically continues through
verified slices until a configured breakpoint, exception or Pause. This also
applies to `launch` with `download:false`. Use `stopOnEntry:true` to retain the
initial stopped behavior. Ordinary `attach` still opens stopped without execution.

For original-loader-style speed, explicitly set `downloadVerification: "transport"`
with `download: true`. This skips memory readbacks and the complete image pass,
while retaining transport reply/status checks, item/register checks, the pinned
image hash, and the entry-jump stop/TF safeguards. The warning/confirmation states
that bulk RAM is unverified: a correct transfer does not prove correct memory,
and silent corruption can be missed. `full` remains the default.
The installed vendor serial packet encoder appends a 16-bit CRC and the packet
decoder validates it (`hstcom32.dll` RVAs `0x2600`, `0x13c0`, `0x2877`–`0x289c`).
Fast mode does not alter this protocol integrity check.

For an existing configuration, use `"request": "launch"`, `"download": true`,
`"mode": "boundedDebug"` and explicit `image`, `bridgeDirectory`, and COM1–COM4
`port`. Add a suitable `preLaunchTask` to build first. `"download": false`
instead uses the existing stopped-target attach path without reset/download.
The existing `"request": "attach"` configurations always remain no-download;
rebuilding locally does not silently replace a running target image. LPT
download is not implemented.
COM sessions request the vendor transport's automatic baud negotiation; the
actual negotiated rate depends on the monitor and connection.

Transfers default to full read-back verification and report progress and timings
in the Debug Console; the startup timeout is 40 minutes. A standalone COM4
transport-only RTSYS transfer acknowledged 2,911,504 bytes in 347.094 seconds
(5 minutes 47 seconds), with zero bulk readbacks. Five 64-byte samples matched
afterward (sample corroboration only). Startup reached the RTSYS/USB 2.04 banner;
`main` and `SRamIdle` breakpoints and instruction steps passed with TF restored,
and `SRamIdle` pointer locals were readable. These checks do not prove whole-image
RAM integrity or general image compatibility.
An interrupted or uncertain download preserves `EtsPendingDownload.bin` and
its image snapshot, and blocks subsequent native target access before DLL
initialization, including from a different caller directory. Preserve both
files and inspect/reset the target deliberately; there is no automatic retry,
rollback, or download-record recovery command. Never delete a record merely
to resume execution. Download tests replace every vendor transport import with
a fake monitor and exercise the real installed loader, including failed
register writes that the loader itself can incorrectly report as successful.
A minimal generated image has also been downloaded and stopped successfully
on the standalone COM4 target. This does not establish general image or LPT
compatibility.

For an interrupted download, stop using the debugger and preserve the record
and snapshot. The record contains the snapshot path and SHA256; verify that
the snapshot matches the recorded hash before handling either file. If the
target cannot be safely inspected or its state is unknown, deliberately reboot
it to the ETS monitor only when discarding the running application is acceptable.
After the monitor is ready, use the record-bound diagnostic below to inspect it.
If the diagnostic fails or crashes, leave the record in place and do not retry
execution. Once the target has been deliberately reset and inspected, archive
the unchanged record and its matching snapshot together outside the bridge
directory before attempting a new, explicitly confirmed download. The archived
record retains the snapshot's original path. This procedure does not recover
an interrupted breakpoint or RAM probe; preserve those journals separately.

An explicit `EtsConfigHost.exe diagnose-download-com4 <recorded-snapshot-path>
<recorded-sha256> [hex-address]` exception permits read-only context and one
64-byte file-backed window diagnosis on COM4.
It requires the exact existing record and verified snapshot, does not load or
execute anything, and never clears the record or declares recovery.
It also reads the FS descriptor, a bounded 64-byte kernel window, and the five
loader items observed in vendor traffic. Descriptor, memory and item replies
must be stable and exactly shaped; register/debug-register context is checked
again afterwards. These undocumented kernel values are diagnostic data, not
an authenticated application or a general system-information API.
At `0x00300000` and `0x00380000`, it also compares DLL and raw code/data
64-byte reads with slices from the overlapping 400-byte loader blocks.
The complete read-only 400-byte block is logged for comparison with retained
pre-probe baselines, not just its 64-byte slice.
Different read paths/window shapes must agree; no discrepant path is silently
trusted. With a checkable pending probe file, only this record-bound read-only
mode may initialize the target. Mutation and uncheckable/directory-collision
probe records remain blocked.

The deliberately separate `probe-download-com4 <recorded-snapshot-path>
<recorded-sha256> TEST-AND-RESTORE-NO-EXECUTION` diagnostic requires explicit
hardware authorization. It tests only the 64-byte windows at `0x00300000` and
`0x00380000`, first confirming stable pre-startup context and matching code/data
selector reads. Before writing, it flushes `EtsPendingDownloadProbe.bin` with
the actual original bytes, image digest, addresses, thread and register context.
Distinct patterns expose cross-window changes; each write is read back twice.
The planned restoration is also verified independently at both windows and
selectors. No load, reset, register write or execution is issued. Any uncertain
transport or restoration retains the probe journal and blocks later target
access, even without the download record. There is no automatic probe recovery;
do not remove either record to bypass this protection. Successful restoration
never removes the probe journal: a within-session restore check cannot prove
that later connections/read shapes will observe the same bytes. Even after
these checks pass, the command reports `within-session-restored=1` and returns
a failure requiring independent reconnect validation. It does not authenticate
or recover the image.

Separately authorized `probe-loader-blocks-com4 <recorded-snapshot-path>
<recorded-sha256> TEST-AND-RESTORE-NO-EXECUTION` tests the two real loader blocks:
400 bytes at `0x002FFF10` and `0x0037FF80`, using the snapshot's exact payloads
through code selector `0x18`. Its version-2 probe journal saves all original
bytes plus the window size and write/restore selectors. Restoration deliberately
uses data selector `0x20` in chunks of at most 64 bytes, checking both complete
windows afterwards. All other probe safety gates and no-execution restrictions
remain unchanged; this is not an image reload or an image repair.

A full RTSYS transfer on the standalone COM4 target passed individual-write
verification but failed the subsequent complete section comparison: a 32-byte
block at `0x00300000` was damaged, matching image bytes from `0x00380000`. Independent,
record-bound reads reproduced the mismatch. The bridge refused startup and
retained its snapshot/record. The cause is not established. These earlier
failures remain archived as evidence; they are not overridden by the later
transport-only startup/debug check described above. Do not resume or discard
an active failure record to bypass its protection.

The authorized live 64-byte data-selector (`0x20`) probe passed its within-session
restore checks with unchanged pre-startup registers and no cross-window changes,
without executing the image. The target window at
`0x00380000` also had damaged bytes (only its first byte of the first 32-byte
block was nonzero). Restoration preserved that already-unconfirmed state;
the original failed-download record and snapshot remain retained as evidence.
An entirely fake-transport RTSYS audit also confirmed correct outgoing
400-byte payloads covering both windows and a complete CODE match afterwards.
This does not establish what happened during the real transfer. Setting
`ETS_AUDIT_WINDOWS=1` for the offline loader fixture prints these payloads;
it does not enable a production/live loader mode.
Comparative fake-transport runs of the vendor loader with and without bridge
verification each issued 7,283 writes and produced matching CODE and `.idata`.
The loader without verification issued no memory reads during loading; bridge
verification added 14,566 memory reads, four register reads and 12 item reads.
This is a concrete traffic/interleaving difference to investigate, not proof
of the failure's cause. Both runs use the bridge's initialization settings and
a fake monitor; they do not establish parity with the original VS6 debugger.

The separately authorized live 400-byte code-selector replay also passed
within-session restore checks with unchanged registers/debug registers and
no cross-window changes. However, a subsequent connection's aligned 64-byte
read at `0x00300000` contradicted those checks, reporting the zero-filled
pattern previously seen at `0x00380000`. Restoration is therefore **unconfirmed**;
neither memory aliasing nor a read/transport defect is established. A blocking
probe-evidence file retains a hash-bound reference to the original 400-byte
baseline log. The old binary journal was deleted too early, so its complete
original MSB is unavailable; there is no automatic recovery from this evidence.
Subsequent DLL/raw code/data and overlapping-block reads agreed on the changed
bytes at both sites, so a DLL-only overlay is not an explanation for those
particular reads. The cause remains unknown; no additional writes are permitted.
Measured against the retained snapshot, the initial 400-byte baselines had 31 differing bytes at
`0x00300000`--`0x0030001E` and 22 at `0x00380001`--`0x0038001E`.
Neither test repairs this state or establishes a successful full RTSYS reload.

Following a user-confirmed monitor-only boot, the first 64-byte read at
`0x00300000` matched its saved pre-probe baseline again. After inspecting
`0x00380000`, a reconnect at `0x00300000` instead returned the zero-filled
32-byte pattern again, including in the complete 400-byte block. No bridge
memory/register writes, reset, reload or execution occurred during this
sequence. All read paths agreed within each inspection. Kernel metadata changed
after the reported boot, but the selected register values stayed the same;
those values do not authenticate application startup or restoration.
Read-order/cache dependence remains a hypothesis, not an established cause.
The recovery evidence remains required.

The `inspectStopped` mode forbids execution. The separate `boundedDebug` mode
supports unconditional source, function and instruction breakpoints at up to
`ets_debug.BREAKPOINT_MAX_COUNT` distinct sites (currently 16), instruction and line step-in,
experimental instruction and line step-over (`next`), bounded EBP-based step-out,
and continue for up to five seconds using the existing watchdog.
Line step-in repeats instruction steps until the source line changes, stopping
at a configured breakpoint or on an event, thread switch, missing source
location, a Pause request, 64-instruction limit or five-second scheduling budget.
Pause takes effect between confirmed instruction steps; an individual instruction
can exceed the budget while awaiting the monitor or timeout.
Instruction step-in also checks all configured sites on the stopped event
thread; stepping does not keep those sites armed for other threads.
When continuing after a breakpoint hit, all configured sites are temporarily
unarmed while the hit instruction is single-stepped; another thread can pass
a configured breakpoint during that window. All-thread breakpoint fidelity
is therefore not guaranteed.
Experimental step-over is not normal full step-over. A live direct DAP
instruction-step-over of the idle-loop NOP at `0x00362295` advanced to
`0x00362296`, with TF clear. A graphical source step from `Sram.cpp:153` to
line 156 succeeded. A source step-over at line 156 executed argument preparation
but paused before the indirect `WaitForMultipleObjects` call; stepping into that
call reached an ETS routine without source. Subsequent live F10 trials with two
enabled breakpoints advanced from line 156 to line 159 and then line 172.
It single-steps a conservative set of instructions. Unprefixed direct near calls
with a verified EBP frame and unprefixed `FF /2` near indirect calls use a
journaled temporary breakpoint at the return site, allowing nested calls to run
without individually stepping their bodies. Direct calls without a verified
EBP frame retain the bounded instruction-stepping path. Return-breakpoint steps
check the thread and EBP frame and stop rather
than reporting a completed step if another thread or frame hits the site, and
pauses if the call has not returned within a 30-second scheduling budget.
Pause is observed between bounded execution slices; a slice can exceed its
budget while waiting for the monitor or watchdog. Common unprefixed two-byte
integer instructions (including `movzx`, `movsx`, `imul` and `setcc`) are
single-stepped as ordinary instructions. Direct branches use vendor-backed
instruction stepping after checking the current instruction
against file-backed executable code; the resulting destination is checked.
Far calls, prefixes, unsupported branches and ambiguous instructions are
refused or cause a pause. Nested calls in the instruction-stepping fallback
are not supported.
With user breakpoints, the adapter temporarily masks maskable interrupts during
each supported instruction step and restores and verifies the original interrupt
and trap flags before continuing. This prevents interrupt-driven thread switches
during that instruction; non-maskable interrupts and synchronous exceptions are
not excluded. During a return-breakpoint wait, the return site and user breakpoint
sites are armed together, and user hits take precedence. Outside that wait,
it pauses at the 64-instruction or scheduling limit (30 seconds with user
breakpoints, five seconds without) or between
instructions when Pause is requested. When a later instruction
is refused, the stop description warns that earlier instructions may have
executed. An individual instruction can exceed that time while waiting for the
monitor or watchdog. Unsupported monitor events, thread changes during
single-stepping, and wrong return-site hits stop the operation rather than being
reported as a completed step. Single-thread execution is not supported.
Step-out requires a CodeView-valid EBP frame and a validated caller return
address. It checks all breakpoint-site bytes and arms the existing journaled
temporary return breakpoint together with configured user breakpoints for a
five-second bound; a user breakpoint hit takes precedence, including at the
return site. When stopped on a user breakpoint it first uses the same
interrupt-masked instruction step as step-over; that step still cannot exclude
non-maskable interrupts or synchronous exceptions. The combined sites must fit
the existing count and nonadjacency limits. A
different thread or stack frame reaching the return address stops with a pause,
not a completed step. A graphical COM4 test from the long-running
`CSRam::SRamEventThread` stopped at the watchdog boundary without returning;
completed step-out, including with user breakpoints, has only been tested
against a simulated backend.
It can stop at an instruction without source and does not unwind FPO frames.

One direct DAP-client test on COM4 attached to the existing
stopped target, stepped the idle-loop instruction from `0x00362295` to
`0x00362296`, then continued to an instruction breakpoint at `0x00362295`.
An independent follow-up check found the target stopped at `0x00362295`,
EFLAGS `0x246` (TF clear), DR0-DR3 zero, DR7 `0x400`, all 64 sampled
breakpoint-site bytes restored, no pending journal, and no helper process.
The test did not use COM5 or issue an application connection request.
Another direct DAP-client test used bounded continues to hit
`CSRam::SRamEventThread` at `Sram.cpp:153` (`0x002C1DD6`) after a natural
timeout and stepped to line 156 (`0x002C1DE0`). A separate inspection
confirmed the event-thread stack, local `this` pointer and watch evaluation.
The same stopped frame was later inspected without execution; DAP expanded
`hHandles` to three raw pointer slots. The pointer values were not dereferenced
or authenticated.
An independent follow-up verified TF clear, DR0-DR3 zero, no enabled hardware
breakpoints, all 64 source-breakpoint-site bytes restored, no pending journal,
and no helper process. No COM5 traffic or application connection request was
sent. These tests cover the observed sites and path only; they do not establish
general source-stepping reliability or, by themselves, live graphical VS Code integration.
One live COM4 DAP continue installed two instruction breakpoints at
`0x00362295` and `0x002C1DD6` and stopped on the first site in event thread 2.
Afterward, both 64-byte target windows matched the image, TF was clear, and no
breakpoint journal remained. This checks only that observed multi-site path;
recovery after interruption and the other hit site remain offline-tested only.
An isolated VS Code extension-host test repeated this live path using the
bounded configuration from `RTSYS.code-workspace`, then instruction-stepped the
idle NOP. It also hit `Sram.cpp:153`, stepped to line 156 and evaluated a local
address. The test was programmatically started, not a manual F5 workflow, and
is guarded by `ETS_LIVE_DEBUG_TEST=YES` in
`vscode-extension\test\integration-live.js`; the source and variable portions
require separate explicit opt-ins.
Source requests replace only that source's breakpoints (Windows paths are
case-insensitive); function and instruction requests replace only their own
category. Same-address aliases share one native site, and removing one alias
does not remove a site still owned by another source/category. Excess distinct
sites, adjacent addresses (one byte apart), ambiguous lines, conditional/hit-count
breakpoints and logpoints are reported as unverified. Adjacent sites are refused
to prevent repeated recovery from rewinding EIP twice.
All active sites are compared with executable bytes before continue.
Multiple sites use `Session.run_until_many`; zero/one site keeps the existing
single-site path. Sites are installed temporarily during continue, backed by
the native durable recovery journal, and restored before reporting a stop.
The actual backend-reported hit address must be an active verified site, and
the stopped event identifies the actual event thread. Recovery now
verifies all 64 recorded site bytes after restoration and retains the journal
if verification or EIP rewind fails. This hardening has only been tested with
the offline native fixture. A continue after
any hit first steps past the restored instruction before rearming all sites;
another configured site, monitor event, watchdog or event-thread switch stops
that step instead of being hidden by a further continue. A normal watchdog stop
reports a pause; an execution failure marks the target state unconfirmed and
blocks further operations in that session. A pending journal blocks adapter
attachment; use CLI `recover` for a breakpoint on the same target.
Instruction stepping records a durable interrupted-step marker before changing
the trap flag or masking interrupts. If a step is interrupted or unconfirmed, the marker blocks
execution and writes; automatic flag recovery is not available. Preserve
the marker and independently inspect the target. One normal COM4 instruction
step completed with TF clear and the marker removed. Interrupted-step handling
is offline-tested only; the marker does not itself stop the target or recover
an interrupted step.

Native target modes use a global mutex to prevent concurrent access by
participating bridge helpers on this computer. Other debuggers do not
participate, and the mutex is not persistent crash recovery. The helper uses
its executable directory for breakpoint journals; if a different caller
directory already contains a journal, it refuses access rather than hiding or
moving that journal.

### Experimental memory editing

Writes are disabled by default and always forbidden in `inspectStopped`.
To permit user-initiated writes in `boundedDebug`, explicitly set
`"enableMemoryWrites": true`. Raw DAP `writeMemory` additionally requires
`"memoryWriteRanges": [{"start": "0x00480000", "end": "0x00480100"}]`;
each hexadecimal range is start-inclusive, end-exclusive, and one range must
cover the entire 1–400 byte write. This example is not a recommendation for
any target. Writes overlapping any executable image section, or with a pending
breakpoint journal, are refused. Partial success is not reported; a failed write
may nonetheless have changed some bytes.

`setVariable` accepts an in-scope, non-const integer or bool scalar local,
supported fixed-array element or direct structure member in the current valid
EBP stack frame, with an exact decimal or hexadecimal integer in range.
Qualified arrays, structures or members are refused, as are structures
containing qualified members. Plain `char` is refused because signedness may
vary by build. Registers, pointers, floats, enums, other frames and expressions
are not writable. The adapter re-resolves the local and checks the stopped
event thread and frame context. Successful writes invalidate frame references
and notify clients that advertise DAP invalidation support; a simulated
VS Code extension-host test verified stack refresh. The native helper writes once and verifies with
two differently initialized 1024-byte receive buffers to detect short or
inconsistent readback. A failure, mismatch, or changed context leaves the
outcome unconfirmed and blocks further operations; disconnect and inspect
before proceeding. No automatic retry or rollback is attempted.
Writes can change application behavior. One live direct DAP test changed and
restored four bytes below the stopped idle thread's stack pointer at
`0x004277DC`, using a four-byte allowlist without executing the target.
The native helper verified each write, and a separate read confirmed the
original bytes were restored. A live VS Code extension-host test also changed
the current-frame integer local `i` from 2 to 1 and restored it to 2 without
resuming. Array-element and structure-member edits remain offline-tested only.
Allowlisted memory can include device registers or volatile state, and two reads
may themselves have side effects. Choose ranges only when their semantics are
known and safe.

Continue and step requests return immediately, with a later stopped event.
Target inspection and further execution requests are rejected while the
bounded operation is running. Breakpoint additions, moves and removals are
queued during execution and applied at the next confirmed stop boundary. During
Continue, the new set is armed automatically for the next slice; a breakpoint
can be missed before that boundary (up to five seconds plus transport and
verification time). A verified VS Code breakpoint means its location resolved,
not that target bytes are currently patched. By default Continue stops after five seconds.
Set `continueUntilPause: true` in a `boundedDebug` configuration to keep running
across verified bounded slices until Pause, disconnect, a breakpoint or an
exception. Each slice briefly stops the target for verification and breakpoint
restoration/rearming; this is not uninterrupted execution. Pause and disconnect
wait for the current slice to stop (up to five seconds of execution plus transport
and verification time). A failed or unconfirmed stop never resumes automatically.
Terminate, exception breakpoints, general class expansion and other workflows
are not implemented in the adapter. One instruction step is not a source
step. On disconnect the target remains stopped.
The target configuration dialog is currently isolated and discards edits; its
configuration options have not been integrated into the adapter. The user
wants all original configurations supported; their semantics and safe
implementation still need investigation and validation.
Offline enumeration of the isolated dialog showed LPT1-3 and COM1-4; AUTO,
9600, 19200, 38400, 57600 and 115200 baud; fixed baud; download, no-download
and attach-to-stopped modes; and ETS base directory. The isolated defaults are
not the real target settings, and presence in the dialog does not establish
how those options must be passed to the backend.

Build the native helper, then package the extension using Node.js 20 or later:

```powershell
& .\Build.ps1
Push-Location .\vscode-extension
npm ci --ignore-scripts
npm run test
npm run package
Pop-Location
```

Install the resulting `.vsix` with VS Code's **Extensions: Install from
VSIX...** command. The package does not include the native helper or vendor
DLLs: keep the bridge folder and installed ETS dependencies available.
The packaging and extension are experimental; installing does not connect to
the target.

For the local bench, open `RTSYS.code-workspace` in VS Code to browse both the
RTSYS project and shared GUI sources without modifying either source tree.
The optional **RTSYS: Build debug image (no deploy)** task runs NMAKE's
`RTSYS.EXE` target directly instead of the makefile's `all` target, avoiding
its two deployment copy commands. It may update local build outputs, including
the image and map. It is not run automatically by either attach configuration.
Building does not reload the target: do not attach the new symbols to an old
target image, even if the sampled verification happens to pass.
The explicit build/download launch uses the checked transfer described above;
the vendor loader's own success code is not trusted. Interrupted transfers
remain blocked for deliberate manual inspection rather than automatic recovery.
Its two attach configurations connect to an already stopped target on COM4:
inspection is read-only, while bounded debug permits execution. Select a
configuration before pressing F5. Neither attach configuration builds, downloads, nor restarts
RTSYS. The workspace uses this machine's paths and must be edited for other
installations; install the VSIX and build the helper first.

To open an extension development host for future testing, use:

```powershell
code --extensionDevelopmentPath='C:\PPM-SharedRam-Investigation\ets-debug-bridge\vscode-extension'
```

The extension contributes an **ETS: Inspect stopped target (read-only)**
debug configuration and an **ETS: Bounded debug (experimental)**
configuration. Example inspection configuration:

```json
{
  "type": "ets",
  "request": "attach",
  "name": "ETS: Inspect stopped target",
  "mode": "inspectStopped",
  "bridgeDirectory": "C:\\PPM-SharedRam-Investigation\\ets-debug-bridge",
  "image": "C:\\2KLA\\RT\\Rtsys\\rtsys.exe",
  "port": "COM4",
  "python": "python"
}
```

Use `"mode": "boundedDebug"` only when authorized to execute the target.
This intentionally changes target execution state and can temporarily patch
target code; it is not read-only.

During a download the bridge supplies an empty command line and environment to
ETS startup callbacks. For an existing target, these callbacks remain stopped
unless `"emptyStartup": true` is explicitly set in a `boundedDebug`
configuration. Enable it only when empty startup data is appropriate: it writes
the callback response into target memory. Callback 207 returns the same host
debugger value (0) configured by the bridge's vendor switch block.
Thread-created notification 208 requires no reply and is reported while continuing.
Other monitor callbacks remain
unsupported and stop visibly.

If the source tree is in a different location from the paths resolved from
the executable's symbols, add `sourceFileMap` to the attach configuration:

```json
"sourceFileMap": {
  "C:\\2KLA\\GUI": "D:\\checkout\\GUI"
}
```

The adapter maps stack-frame source paths to the local directory and maps
source breakpoint requests back to symbol paths. Both sides must be absolute
Windows directories; entries may not overlap on either side. Unmatched paths
are unchanged. A breakpoint is unverified if mapped paths collide at its line
and resolve to multiple addresses. Mapping does not verify that local source
matches the binary.

The debugger port accepts COM1 through COM4 and LPT1 through LPT3; it defaults
to COM4. Only COM4 has been verified against a live target. The port selection
and vendor settings for COM1–COM4 and LPT1–LPT3 are checked offline using
isolated settings; no LPT device or driver has been tested. LPT operation
requires a compatible vendor I/O driver and remains unverified. Starting this
configuration opens the monitor connection; it is not an offline action.
**Do not start it without coordinating bench ownership and obtaining
authorization for live work.** It does not send an SRAM application connect
request. RTSYS accepts only one SRAM application connect per application start;
do not resend it or guess/reset message sequence numbers. An explicitly
authorized image download replaces that application state and invalidates
previous connection/counter assumptions.
For CLI operations including breakpoint recovery on a different debugger port,
put `--port COM2` before the command, for example
`python ets_debug.py --port COM2 recover`. Recovery must use the same target
and session that created the journal; choosing a port does not verify identity.

## Source cursor operations and editing

While stopped, place the editor cursor on an executable source line and choose
**ETS: Run to Cursor**. It temporarily adds that site without replacing user
breakpoints; the first encountered user breakpoint still wins. Pause cancels the
operation at the next verified slice boundary. The temporary site is removed at
the stop. Breakpoint changes while stopped are applied on the next Continue.

**ETS: Set Next Statement** (also DAP `gotoTargets`/`goto`) requires explicit
`enableSetNextStatement:true` in `boundedDebug`. It changes EIP without executing
intervening code and can change application behavior. Only locations in the
current validated EBP procedure/frame are accepted, within a 400-byte verified
code window. Calls, branches, stack/frame-register changes, unsupported
instructions and prologues/epilogues are refused. The extension asks for
confirmation. A flushed `ETSJ` record in `EtsPendingBreakpoint.bin` precedes the
register write; success verifies the new EIP and unchanged context before deleting
it. Any uncertainty retains the record and blocks execution. This record requires
manual inspection; breakpoint recovery must not interpret it as an INT3 journal.

Locals/Watch inspection and existing guarded integer-local edits remain available.
Set `enableMemoryWrites:true` for editing; raw memory writes additionally require
an explicit covering `memoryWriteRanges` entry. Pointer, floating-point, register
and arbitrary expression assignments remain unsupported.

In `boundedDebug`, VS Code **Restart** explicitly resets the target and reloads
the current image from disk using the existing guarded serial download path.
It discards the running application and does not show a second confirmation
dialog. It does not rerun `preLaunchTask`. Restart waits for an active bounded
execution slice to stop and restore its breakpoints, then reloads and asks VS Code
to resend breakpoints. The launch's `stopOnEntry` and `downloadVerification`
settings are reused; an attach defaults to running after configuration and full
read-back verification. A failure is reported in the Debug Console and terminates
the debug session; preserve any recovery record and snapshot. Restart is unavailable
in `inspectStopped` or on LPT. A live restart reset and transferred the image,
but full verification failed at `0x00300000`; startup was not attempted and
the recovery record and snapshot were retained. VS6's potential restart
without retransferring the image remains under investigation.

The adapter accepts zero-byte viewer probes without target I/O and `readMemory`
requests up to 64 KiB in bounded 400-byte vendor transfers. A short transfer fails
the request rather than presenting partial data as a complete read.
VS Code's **View Binary Data** action
can open a hexadecimal memory viewer for a variable with a memory reference.

An authorized graphical COM4 F5 test transferred 2,911,504 initialized bytes in
346.812 seconds using transport verification, then stopped automatically at the
preconfigured `Sram.cpp:152` breakpoint (`0x002C1DCF`). VS Code displayed
`CSRam::SRamEventThread` and `SRamIdle` frames, locals and the handle array.
Changing integer local `i` from 2 to 3 and back to 2 passed without execution.
Set Next Statement moved 152 to 153 and back without executing the assignment.
Replacing the breakpoint with line 153 and continuing stopped at `0x002C1DD6`,
with `bContinue` now 1. Run to Cursor stopped at line 156 (`0x002C1DE0`) while
the user breakpoint remained configured. View Binary Data showed `02 00 00 00`
at `&i` (`0x00494FA4`). Reattachment for the memory-view fix required no reload.
The test breakpoint was disabled and the application left running through
repeated verified slices. This does not prove whole-image RAM integrity,
arbitrary jumps, general unwinding or unsupported assignment types.

## Offline validation

From this directory:

```powershell
python -B -m unittest -v test_ets_debug test_ets_dap
node --test vscode-extension\test_extension.js
```

`Test.ps1` additionally compiles hardware-free native recovery, target-guard
and vendor-loader fixtures. Loader tests generate small original PE images,
replace all backend transport imports, and test snapshot pinning, read-back
failures, short/malformed protocol data, bootstrap corruption and persistent
refusal after a failed transfer. They never open a hardware port.

The Python suite also runs the adapter as a subprocess against a simulated
session using the local NB11 image; it does not open a serial port. A separate
VS Code extension-host integration test under `vscode-extension\test` also
passed against the simulated backend, including two source breakpoints.

### Hardware-free graphical smoke test

The simulated VS Code F5, breakpoint, step-in and disconnect workflow has been
manually verified; the target was not involved.

The project also contains a simulated bridge that never opens the monitor
port or executes on the target. It uses the real local NB11 image and source
paths, so the reference `C:\2KLA\RT\Rtsys\rtsys.exe` must be available. After
installing the VSIX, add this configuration to a VS Code workspace:

```json
{
  "type": "ets",
  "request": "attach",
  "name": "ETS: simulated smoke test (no hardware)",
  "mode": "boundedDebug",
  "bridgeDirectory": "C:\\PPM-SharedRam-Investigation\\ets-debug-bridge\\vscode-extension\\test\\fake-bridge"
}
```

Select it and press F5. The simulated event thread should stop in
`CSRam::ShramRead` at `Sram.cpp:409`. Add one breakpoint on that line,
continue, then use step-in; the simulation should stop on line 410.
Disconnect when finished. This verifies the VS Code interaction against the
simulator only; it is not evidence of manual graphical debugging against the
real target. The simulator lives in the project folder, not in the VSIX.
Do not use the normal bridge path for this smoke test: that would open the
real debugger port.

`Test.ps1` also runs the Python suites alongside the existing isolated
registration-free helper tests. `Build.ps1` builds the x86 native and .NET
helpers using installed tools and vendor headers. Neither script builds RTSYS.
The test script compiles an isolated mock native recovery fixture and verifies
full 64-byte restoration, restart after partial recovery, malformed records,
and record retention after simulated failures. It does not open a serial port.
The Git ignore rules exclude generated binaries, caches, and the temporary
breakpoint recovery journal. Never delete or commit a pending journal to
bypass recovery.

The native helper now explicitly reports whether the pre-restoration monitor
event was the installed INT3. A watchdog stop at the same address is not
classified as a breakpoint hit. Breakpoint addresses outside the native
recovery range (`0x00100000` through `0x07FFFFC0`) are rejected before any
patch is installed. A live two-site continue verified hit reporting at the
observed `0x00362295` breakpoint; watchdog races and recovery remain
offline-tested. Rebuild the native helper with `Build.ps1` before using the
updated Python code.
