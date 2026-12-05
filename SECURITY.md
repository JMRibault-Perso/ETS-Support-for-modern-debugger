# Security and safety

This project controls legacy target memory and execution through a debugger
transport. It must not be used on machinery without explicit authorization and
a safe recovery procedure.

## Reporting

Report security-sensitive implementation issues privately using GitHub's
private vulnerability reporting mechanism. If that is unavailable, open an
issue containing no exploit detail and request a private contact channel.

Do not publish credentials, vendor binaries, proprietary images, production
source, machine configuration, or an actionable exploit in a public report.

## Safety model

- Treat writes, stepping, breakpoint patching, Set Next Statement, thread
  control, I/O access, and image download as state-changing operations.
- Use only one debugger owner for a target transport.
- Preserve recovery records and snapshots after uncertain operations.
- Disconnect machinery and establish a safe restart procedure before testing.
- Do not silently delete records, retry failed writes, or resume after an
  unconfirmed target state.

## Supported versions

Security fixes apply to the current tagged release and the latest `main`
branch. Older releases remain downloadable but are not maintained.
