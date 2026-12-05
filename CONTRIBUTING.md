# Contributing

Contributions are welcome, especially reports from people with other Phar Lap
ETS targets, ETS versions, target images, transport hardware, or DOS-extender
configurations.

## Before contributing

- Do not submit vendor DLLs, ETS SDK files, vendor headers, proprietary target
  images, credentials, machine configuration, or customer source code.
- Do not test on machinery that has not been explicitly disconnected and made
  safe for debugger experiments.
- Keep target-memory changes bounded and preserve interrupted-operation
  journals until the target state is understood.

## Reproducing a problem

Open an issue with:

1. Host Windows and VS Code versions.
2. Extension and bridge version.
3. ETS monitor and debugger DLL versions, if known.
4. Transport type (`COM1`-`COM4`, or unverified LPT).
5. Whether the report used attach, vendor launch, or explicit download.
6. Sanitized Debug Console output.
7. The smallest source/command sequence that reproduces the problem.
8. A description of the target state and any preserved recovery record.

Do not include vendor binaries, full target images, personal data, production
machine configuration, or proprietary source.

## Development

From the repository root:

```powershell
.\Build.ps1
.\Test.ps1
python -m unittest -v test_ets_debug test_ets_dap
cd vscode-extension
npm test
npm run package
```

Target changes should include focused tests. Documentation-only changes do not
need hardware validation, but behavior affecting execution, breakpoints,
downloads, memory writes, or recovery requires relevant offline and live
acceptance evidence before release.

## Pull requests

Keep changes scoped to the ETS debugger. Do not alter target application source,
production firmware, or deployment behavior as part of an extension fix.

Explain:

- the user-visible behavior;
- the vendor ABI assumption;
- bounds and failure behavior;
- tests performed;
- hardware state before and after live tests;
- any copied or licensed third-party material.
