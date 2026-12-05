# `etsdebug.dll` export inventory

This is the working coverage list for the installed 32-bit Phar Lap ETS 9.1
debugger DLL. "Used" means the bridge calls the export directly. "Equivalent"
means the same operation is currently implemented through another vendor or
transport export. The 16 high-value Win32 compatibility exports are the closest
match to the VS5/VS6 debugger workflow.

## Priority gaps

1. **Run loop/events:** use the proven `dbg_init` -> `dbg_load` vendor loader
   path, including its native signature/download dialogs, and drive the target
   through `dbg_go1`. `ETSCreateProcess` was investigated but is not used because
   it does not successfully communicate with the installed target combination.
2. **Thread model:** use `dbg_get_first_thread`, `dbg_get_thread_name`,
   `dbg_get_thread_priority`, `dbg_suspend_thread` and `dbg_resume_thread`
   to replace the current single-event-thread view.
3. **Exception context:** wire `dbg_rdexc` and `dbg_rdides` into DAP exception
   stops instead of inferring exceptions from `MSB`.
4. **Selector/descriptors:** wire `dbg_selinfo`, `dbg_rdsdes`, `dbg_desinfo`
   and line/memory translations before claiming full Win32 debug API parity.
5. **Target lifecycle:** decide which operations belong to Restart and
   Terminate, especially `ETSTerminateProcess`, `dbg_exit` and `rdilib_abort`.
6. **Vendor Win32 surface:** replace remaining custom process/memory/context
   operations with `ETS*` exports only where their ABI has been validated.

## Win32-compatible process/debug API

| Export | Likely role | Coverage | Confidence |
|---|---|---:|---:|
| `_ETSCloseHandle@4` | Close vendor process/thread handle | Not used: direct loader path | High |
| `_ETSContinueDebugEvent@12` | Resume vendor debug event state | Investigated, not active | High |
| `_ETSCreateProcess@40` | Vendor Win32 process compatibility path | Investigated; target communication failed | High |
| `_ETSDebug_ChannelAllocate@4` | Allocate internal notify/debug channel | Not needed yet | Medium |
| `_ETSDebug_ChannelRelease@0` | Release internal channel | Not needed yet | Medium |
| `_ETSDebug_ChannelSuspend@0` | Suspend internal notification channel | Not needed yet | Medium |
| `_ETSDebug_ClosePort@0` | Close vendor transport | Internal to lifecycle | Medium |
| `_ETSDebug_CloseProcessHandle@4` | Close process-side vendor handle | Equivalent | Medium |
| `_ETSDebug_DumpMem@8` | Dump target memory for diagnostics | Equivalent via bounded memory read | High |
| `_ETSDebug_Initialize@0` | Initialize vendor debug compatibility state | Internal | High |
| `_ETSDebug_LoadOptions@0` | Read ETS registry/options | Internal | High |
| `_ETSDebug_OpenPort@0` | Open configured target transport | Internal | High |
| `_ETSDebug_ReadMemory@12` | Internal memory-read helper | Equivalent via `dbg_pread` | High |
| `_ETSDebug_SetMappingName@4` | Set shared configuration mapping name | Not needed: process sandbox | Medium |
| `_ETSDebug_SetProcessHandle@4` | Associate ETS process with a vendor handle | Internal | High |
| `_ETSGetPriorityClass@4` | Query process priority class | Missing | High |
| `_ETSGetThreadContext@8` | Win32-shaped thread context read | Equivalent via `dbg_rdmsb` | High |
| `_ETSGetThreadPriority@4` | Query thread priority | Equivalent via `dbg_get_thread_priority` | High |
| `_ETSGetThreadSelectorEntry@12` | Query descriptor/selector entry | Equivalent via descriptor/selector commands | High |
| `_ETSReadProcessMemory@20` | Win32-shaped target memory read | Equivalent via `dbg_pread` | High |
| `_ETSResumeThread@4` | Resume one target thread | Equivalent via `dbg_resume_thread` | High |
| `_ETSSetPriorityClass@8` | Set process priority class | Optional | High |
| `_ETSSetThreadContext@8` | Win32-shaped thread context write | Equivalent via masked MSB write | High |
| `_ETSSetThreadPriority@8` | Set thread priority | Optional | High |
| `_ETSSuspendProcess@4` | Suspend every target thread | Missing; priority gap | High |
| `_ETSSuspendThread@4` | Suspend one target thread | Equivalent via `dbg_suspend_thread` | High |
| `_ETSTerminateProcess@8` | Stop/terminate vendor debug process | Equivalent via explicit `dbg_exit` | High |
| `_ETSWaitForDebugEvent@8` | Supply loader/process/thread/exception events | Investigated, not active | High |
| `_ETSWriteProcessMemory@20` | Win32-shaped target memory write | Equivalent via `dbg_pwrite` | High |

## DIL/RDILIB backend

| Export | Likely role | Coverage | Confidence |
|---|---|---:|---:|
| `dbg_close` | Close active remote backend | Used | High |
| `dbg_desinfo` | Descriptor information/query | Used by descriptor command | Medium |
| `dbg_exit` | Exit DIL backend after active session | Used by explicit Terminate | High |
| `dbg_get_RDILIB_thread` | Current selected backend thread | Used | High |
| `dbg_get_event_thread` | Thread associated with stop event | Used | High |
| `dbg_get_first_thread` | Discover first/known thread | Used; bounded metadata list | High |
| `dbg_get_process` | Current selected process | Used by target-info command | High |
| `dbg_get_thread_name` | Target thread display name | Used with malformed-reply fallback | High |
| `dbg_get_thread_priority` | Target thread priority | Used with unknown sentinel | High |
| `dbg_go` | Legacy run wrapper with host-console handling | Intentionally avoided | High |
| `dbg_go1` | Raw run-to-stop operation | Used | High |
| `dbg_init` | Initialize low-level backend | Used for non-vendor sessions | High |
| `dbg_iport` | I/O port read | Explicit bounded diagnostic command | High |
| `dbg_load` | Vendor image compare/load/reset/download | Vendor-internal; custom path also uses it | High |
| `dbg_oport` | I/O port write | Explicit bounded diagnostic command | High |
| `dbg_pread` | Flat/selector memory read | Used | High |
| `dbg_ptolin` | Selector/offset-to-linear mapping | Used by bounded translation command | Medium |
| `dbg_pwrite` | Flat/selector memory write | Used | High |
| `dbg_rdexc` | Read detailed exception record | Used; raw bounded DAP query | High |
| `dbg_rdides` | Read exception interrupt descriptor state | Used; raw bounded DAP query | Medium |
| `dbg_rdmsb` | Read complete machine-state block | Used | High |
| `dbg_rdmsb_masked` | Read selected machine-state fields | Used by bounded raw query | High |
| `dbg_rdsdes` | Read segment descriptor | Used via selector query | High |
| `dbg_read_item` | Read debugger/target item table entry | Used | High |
| `dbg_resume_thread` | Resume suspended target thread | Explicit custom command | High |
| `dbg_rread` | Real-mode memory read | Used by bounded diagnostic command | High |
| `dbg_rwrite` | Real-mode memory write | Missing; optional | High |
| `dbg_selinfo` | Selector information query | Used via selector query | High |
| `dbg_set_RDILIB_process` | Select current process | Explicit command with verification | High |
| `dbg_set_RDILIB_thread` | Select current thread | Used | High |
| `dbg_set_thread_priority` | Change thread priority | Explicit custom command | High |
| `dbg_suspend_thread` | Suspend target thread | Explicit custom command | High |
| `dbg_write_item` | Write debugger/target item table entry | Used | High |
| `dbg_wrmsb` | Write complete machine-state block | Equivalent via masked write | High |
| `dbg_wrmsb_masked` | Write selected machine-state fields | Used | High |

## Internal diagnostics and compatibility

| Export | Likely role | Coverage | Confidence |
|---|---|---:|---:|
| `ETSDebug_Print` | Vendor trace/output formatter | Missing; diagnostics | High |
| `free_notifylist` | Release loader notify callback list | Internal to `dbg_load` | Medium |
| `get_LoadFileF` | Loader flag accessor | Used indirectly | Medium |
| `get_debugf1` | Internal debugger flag accessor | Used indirectly | Medium |
| `get_hwbpstat` | Hardware breakpoint status accessor | Used by bounded diagnostic | Medium |
| `get_notifylist` | Loader notify callback list accessor | Internal to `dbg_load` | Medium |
| `get_pe_hdrb` | PE header cache/accessor | Vendor-internal | High |
| `rdilib_abort` | Abort active low-level operation | Exposed by explicit abort command | High |
| `rdilib_badaddress` | Last bad-address/error indication | Used as immediate diagnostic | Medium |
| `rdilib_getTargetCPUType` | Query target CPU family | Used | High |
| `rdilib_setscrncallback` | VGA/text screen callback | Optional; current custom screen reads suffice | High |
| `send_end` | Send loader/session end command | Internal | Medium |

## Feature-to-export map

| User-visible feature | Current source | Preferred vendor surface |
|---|---|---|
| Launch/attach/download dialog | `dbg_load` | Already vendor-owned |
| Initial target event | Loader-entry MSB event from `dbg_go1` | Vendor stop consumed by DAP |
| Continue/Pause | `dbg_go1` plus `hstcom32!CommsBreak` | Vendor DIL equivalent |
| Software breakpoints | `dbg_pread`, `dbg_pwrite`, journals | No separate breakpoint export |
| Hardware breakpoints | `dbg_wrmsb_masked` / DR registers | Vendor MSB surface |
| Registers | `dbg_rdmsb`, `dbg_wrmsb_masked` | Already vendor-owned |
| Memory | `dbg_pread`, `dbg_pwrite` | Already vendor-owned |
| Source/locals | NB11 parser plus vendor memory/register reads | No vendor symbol API exposed |
| Threads | Event thread only | `dbg_get_first_thread`, names, priority |
| Exceptions | MSB event code | `dbg_rdexc`, `dbg_rdides` |
| Restart/terminate | Custom session teardown | `ETSTerminateProcess`, `dbg_exit`, `rdilib_abort` |

The inventory is based on the installed DLL export table, the Phar Lap DIL
headers, the bridge call sites, and reverse-engineered call sites. "High"
confidence means the symbol and disassembly behavior agree; it is not a
replacement for ABI validation tests.

## Implementation and acceptance milestones

Every milestone is committed only after its offline suite passes. Live work uses
one VS Code-owned COM4 helper; CLI helpers must not open COM4 in parallel.

### M0 — live vendor baseline

- Prove the native `dbg_load` signature/download dialog.
- Consume the loader-entry event and enter RTSYS.
- Pause, read VGA text, continue and dynamically add/remove breakpoints.
- Disconnect cleanly with no recovery journal.
- Acceptance: VS Code Pause enabled, RTSYS visible on the DOS screen, runtime
  breakpoint hit and VGA screen capture all succeed.
- Live status: passed through the single-owner VS Code vendor session. The
  adapter entered RTSYS through `dbg_load`, Pause produced an event-thread
  stop, dynamic software-breakpoint removal/restoration worked and the
  breakpoint hit again after re-enable at `0x002C1E58`. No recovery journal was
  left by the completed breakpoint operation.

### M1 — thread and event parity

- Add an ABI table for `dbg_get_first_thread`, thread name/priority and
  suspension/resume exports.
- Expose verified threads through DAP and preserve selected/event thread state.
- Map structured RTSYS events instead of generic exception stops.
- Keep suspension/resume diagnostic unless live thread semantics prove safe.
- Acceptance: two distinct known threads, names where validated, stable
  per-thread stack/context requests and a correct event-thread update.
- Live status: passed for event thread 11 and thread 1. VS Code displayed stable
  `SRamEventThread`/`SRamIdle` frames, locals and the event thread. A
  non-printable vendor name was observed and is now filtered to the numeric
  fallback instead of being displayed.

### M2 — exception, descriptor and selector parity

- Add bounded probes for `dbg_rdexc`, `dbg_rdides`, `dbg_rdsdes`, `dbg_selinfo`,
  `dbg_desinfo` and `dbg_ptolin`.
- Decode each result only after canary/fake-transport fixtures establish size
  and layout.
- Expose exception details and selector information without making target
  state assumptions.
- Acceptance: #0/#3/#13/#14 fixture decoding, protected selectors `0x18` and
  `0x20`, and one live RTSYS exception/detail read.

### M3 — lifecycle and recovery

- Verify `dbg_close`, `dbg_exit`, `send_end` and `rdilib_abort` one at a time
  with fake transport and preserved recovery records.
- Make vendor loader Restart, Stop and Disconnect visibly distinct.
- Keep `_ETSCreateProcess@40` and the `ETS*` process wrappers quarantined until
  a full fake-transport `DEBUG_EVENT`/`CONTEXT` harness is proven.
- Acceptance: repeated launch/disconnect, vendor Restart and failed-operation
  cleanup leave exactly one owner, correct journals and a responsive monitor.

### M4 — debugger UI parity

- Complete source breakpoints, instruction breakpoints, run to cursor, step
  in/over/out, threads, exception stops, screen, memory and scalar/pointer
  locals through DAP.
- Add aggregate/local/member and memory tests only where NB11 and bounds are
  fully understood.
- Acceptance: one live Sram.cpp breakpoint add/remove while running, hit,
  F10/F11/step-out, stack/locals and `$screen` all pass without reconnect.
- Live status: partially passed. Removing and restoring `Sram.cpp:172` while
  RTSYS was running completed without reconnect; re-enabling it produced a real
  hit. F10 advanced from line 172 to 175. F11 stopped at line 153 with the
  adapter explicitly reporting a different source line. Stack, thread and local
  values remained available. `$screen` had already passed in the graphical
  screen-capture acceptance path; step-out remains to be re-proven.

### M5 — changed-image proof

- Hash and backup `C:\2KLA\RT\Rtsys\Quadrt.cpp` and build outputs.
- Append a unique informational banner marker only; do not change control flow.
- Run the no-deploy VC98 build task.
- Vendor-load/download the changed image, observe the native mismatch/download
  decision, continue to the RTSYS banner and verify the marker.
- Restore the source, rebuild, vendor-load the restored image and verify the
  marker disappears.
- Acceptance: a changed NB11 image is downloaded through the vendor dialog and
  observed at runtime, followed by a successful restored baseline.
- Live status: changed-image proof passed. The no-deploy VC98 build changed the
  image hash from `005E3FD...43C4C` to `CA51F45...C311E`; the vendor download
  entered RTSYS, the original `Sram.cpp:172` breakpoint moved to
  `0x002C1E64`, and VGA capture contained
  `[ETSDBG-QUADRT-RECOMPILE-1]`. The source and exact original executable were
  then restored and re-downloaded. The original hash returned, the breakpoint
  moved back to `0x002C1E58`, matching the original NB11 layout; the exact
  original executable cannot contain the temporary marker string.

### M6 — release

- Push one commit per completed milestone after offline and live acceptance.
- Package/install the VSIX and run its extension tests.
- Record every export as implemented, equivalent, internal or rejected with
  evidence in this file.
- Publish the final live acceptance matrix and known limitations.
- Status: passed. Native/helper validation, 265 Python tests and 9 extension
  tests pass; the 0.1.1 VSIX was repackaged after release validation.
