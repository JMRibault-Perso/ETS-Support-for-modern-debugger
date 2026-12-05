# Phar Lap ETS Debugger for VS Code

Modern source debugging for 32-bit Phar Lap ETS targets.

This project connects VS Code to the **Phar Lap ETS debugger integration that
was originally used by the Visual Studio 6 extension**. The old Visual Studio 6
UI is replaced by VS Code, while the installed ETS DLLs continue to provide the
target connection, image check/download dialogs, monitor communication, and
low-level debug operations.

The project is MIT licensed. It does not contain or redistribute Phar Lap
software. Users must already have a licensed local ETS installation and
their own target executable, symbols, and source.

## Install and use

The easiest way to use the debugger is the VS Code extension:

1. Install the latest VSIX from
   [GitHub Releases](https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger/releases).
2. Open the target's source/build folder in VS Code.
3. Run **ETS: Configure local dependencies**.
4. Select the installed ETS `bin` directory.
5. Select the local Python 3 executable if `python` is not already available.
6. Add an ETS launch configuration and point `image` at the PE executable with
   NB11 symbols.
7. Map the source path stored in the symbols to the opened workspace.
8. Select **ETS: Launch and debug** and press F5.

The normal path is the original Phar Lap ETS Visual Studio 6-compatible loader.
It compares the selected local executable with the target and displays the ETS
image/signature dialog when a download decision is needed. Most users should not
select a separate forced-download mode.

See the complete
[extension user manual](vscode-extension/README.md) for installation,
configuration, source mapping, recovery, troubleshooting, and limitations.

## Normal launch configuration

```json
{
  "type": "ets",
  "request": "launch",
  "name": "ETS: Launch and debug",
  "mode": "boundedDebug",
  "vendorBackend": true,
  "download": false,
  "image": "C:\\path\\to\\target.exe",
  "port": "COM4",
  "sourceFileMap": {
    "C:\\original-build-source": "${workspaceFolder}"
  }
}
```

In this configuration:

- `vendorBackend: true` selects the Phar Lap ETS Visual Studio 6-compatible
  debugger path. The property name is historical implementation terminology;
  no ETS DLLs or Visual Studio 6 add-in files are bundled.
- `download: false` does not force a second reload flow. It asks the original ETS
  loader to compare/connect and present its normal mismatch or download decision.
- `image` is the application executable with NB11 symbols. It is not inferred.
- `sourceFileMap` translates source directories embedded in NB11 symbols to the
  local source checkout.
- `port` selects the serial connection. COM4 is the most extensively validated
  transport.

## What works in VS Code

- Source, function, and instruction breakpoints
- Continue and Pause
- Step in, step over, and step out
- Call stack and per-thread context
- Registers, scalar/pointer locals, supported arrays and structures
- Watches and hover evaluation
- Hexadecimal memory viewing and explicitly enabled bounded writes
- Run to Cursor and optional Set Next Statement
- Thread names, priorities, suspend/resume, and selection
- VGA text-screen capture
- Selector/descriptor, exception, IDT, process, I/O, and real-mode diagnostics
- ETS image signature/download through the original loader dialog

The debugger uses one native helper for the target port. Do not run a second
CLI debugger, serial terminal, or VS Code session on the same port.

## Attach without starting the application

Use this when the ETS application is already stopped and should not be reset:

```json
{
  "type": "ets",
  "request": "attach",
  "name": "ETS: Inspect stopped target",
  "mode": "inspectStopped",
  "image": "C:\\path\\to\\target.exe",
  "port": "COM4",
  "sourceFileMap": {
    "C:\\original-build-source": "${workspaceFolder}"
  }
}
```

`inspectStopped` is read-oriented. Use `boundedDebug` when the target may run
and software breakpoints may temporarily change target code.

## Advanced: direct bridge mode

The repository also contains an independent direct bridge implementation used
during development and compatibility testing. It can be selected by leaving
`vendorBackend` out of a configuration and using the custom launch/download
options.

This is an **advanced/prototype mode**, not the recommended user workflow. It
exists for:

- low-level protocol experiments;
- bounded image transfer and verification research;
- fake-transport/offline testing;
- investigating ETS operations not yet proven through the original Visual
  Studio 6 integration.

It is intentionally less polished than the normal ETS VS6-compatible path and
may require additional recovery handling. See
[VENDOR_API.md](VENDOR_API.md) and the source-level tests before using it.

## Safety

- Disconnect machinery or establish a safe restart procedure before debugging.
- Use only one process on the selected target port.
- Treat memory writes, Set Next Statement, thread control, image download, and
  I/O writes as state-changing operations.
- Do not delete recovery journals merely to start another session.
- Preserve `EtsPendingBreakpoint.bin`, `EtsPendingDownload.bin`, and
  `EtsPendingDownloadProbe.bin` together with any referenced snapshot after an
  interrupted or uncertain operation.
- A target reboot discards the running application state.

More detail is in [SECURITY.md](SECURITY.md).

## Limitations

- This is not a claim of complete compatibility with every Visual Studio 6
  debugger operation or every Phar Lap ETS target.
- LPT operation requires a compatible legacy driver and remains unverified on
  modern 64-bit Windows.
- Thread enumeration is bounded by the installed ETS interface.
- Stepping deliberately rejects unsupported or ambiguous instructions.
- Optimized/FPO stack frames may not unwind.
- Conditional breakpoints, hit counts, and logpoints are not established.
- Hovering pointers may read target/device memory.
- Source text on disk is mapped by NB11 paths; it is not authenticated as the
  exact source used to build the executable.

The low-level coverage and evidence are documented in
[VENDOR_API.md](VENDOR_API.md).

## Project layout

- [vscode-extension/](vscode-extension) — installable VS Code extension and
  user manual
- [ets_dap.py](ets_dap.py) — Debug Adapter Protocol implementation
- [ets_debug.py](ets_debug.py) — CLI/debug protocol and NB11 symbol support
- [EtsConfigHost.cpp](EtsConfigHost.cpp) — native x86 host and ETS loader bridge
- [EtsSession.h](EtsSession.h) — target session, recovery, stepping, and
  breakpoint handling
- [VENDOR_API.md](VENDOR_API.md) — installed ETS export inventory and coverage

## Build and test

From the repository root:

```powershell
.\Build.ps1
.\Test.ps1
python -m unittest -v test_ets_debug test_ets_dap

cd vscode-extension
npm test
npm run package
```

The extension package contains the adapter, x86 helper, documentation, license,
and original icon. It never contains installed ETS DLLs, ETS headers, or a target
application.

## Contributing and licensing

- [MIT License](LICENSE)
- [Contributing guide](CONTRIBUTING.md)
- [Security and safety](SECURITY.md)
- [Publishing checklist](PUBLISHING.md)

Phar Lap, ETS, Visual Studio, and Windows are names associated with their
respective owners. This independent project is not affiliated with or endorsed
by those owners.
