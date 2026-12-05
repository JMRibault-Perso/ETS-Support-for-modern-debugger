# Launch messages

## LinkedIn

### Main post

Another “obsolete” technology has found a new life.

I may be one of very few people in 2026 who still needs to debug a Phar Lap ETS
target running DOS from a Windows development machine—but perhaps I am wrong.

I have just published **Phar Lap ETS Debugger for VS Code**, an MIT-licensed
open-source extension that connects modern VS Code debugging features to the
locally installed ETS vendor debugger:

- source breakpoints
- step in / step over / step out
- stack frames, locals, watches, and registers
- memory and thread inspection
- VGA screen capture
- vendor-controlled image mismatch and download dialogs

The project deliberately does **not** ship vendor DLLs, ETS SDK material, or
target software. Users need their own licensed ETS installation and matching
NB11 target image/symbols.

This started as a practical preservation project for old DOS-based industrial
and embedded systems. If you still maintain a Phar Lap ETS machine in 2026—or
simply enjoy rescuing perfectly functional technology from the “unsupported”
drawer—I would genuinely like to hear from you.

Repository:  
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger

Release:  
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger/releases/tag/v0.2.2

Independent open-source project; not affiliated with or endorsed by Phar Lap,
IntervalZero, Microsoft, or National Instruments.

#OpenSource #RetroComputing #DOS #LegacySoftware #EmbeddedSystems
#IndustrialAutomation #VSCode #DeveloperTools #SoftwarePreservation

### Shorter post

My DOS debugger can now run inside VS Code, which means “obsolete” may have
been too strong a word.

I have released an MIT-licensed open-source debugger for Phar Lap ETS targets:
source breakpoints, stepping, stack/locals, memory, threads, VGA screen capture,
and vendor image loading.

I may be the only person who needs this in 2026, but if anyone else is still
maintaining ETS/DOS industrial or embedded software, here is one more tool you
do not have to build from scratch.

Project:
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger

#RetroComputing #DOS #OpenSource #VSCode #EmbeddedSystems #SoftwarePreservation

## Reddit

### r/ReverseEngineering — technical framing

**Title:** Reverse-engineering Phar Lap ETS's old VS6 debugger path into a modern VS Code extension

I have spent time investigating how the installed 32-bit Phar Lap ETS host DLLs
were used by the old VS6 debugger add-in, then built an MIT-licensed VS Code
debugger around the working behavior.

The result supports real source breakpoints, bounded stepping, stack/locals,
register and memory access, threads, VGA screen capture, and the vendor
signature/download dialog. A notable lesson was that the tempting Win32-shaped
debug process APIs were not the most reliable path for this target; the stable
path was through the vendor DIL loader and carefully bounded raw operations.

Vendor DLLs, headers, SDK files, and target application files are not
distributed. A user needs a licensed local ETS installation and matching NB11
symbols.

Repository:
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger

Release:
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger/releases/tag/v0.2.2

I know this is extraordinarily niche. If you have worked with ETS, DOS
extenders, RDILIB, NB11 symbols, or old VS debugger COM interfaces, I would
especially welcome corrections and other target reports.

### r/retrocomputing or related preservation community

**Title:** Another obsolete technology finds a new life: Phar Lap ETS debugging from VS Code

I may be the last person in 2026 debugging a Phar Lap ETS/DOS target through a
Windows host, but I decided to open-source the result in case I am wrong.

This extension brings source breakpoints, stepping, stack/locals, registers,
memory, threads, VGA screen capture, and image loading into VS Code. It uses the
user's locally installed ETS vendor DLLs; those files and target software are
not bundled.

Think of it less as “DOS comeback” and more as software archaeology that still
has to fix real machines.

Repository:
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger

Release:
https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger/releases/tag/v0.2.2

If you are still running ETS, maintaining old industrial systems, or know
another useful source of ETS documentation, I would love to compare notes.

### Hacker News / “Show HN”

**Title:** Show HN: A VS Code debugger for Phar Lap ETS targets running DOS

I built an MIT-licensed source debugger for the tiny intersection of people
still running Phar Lap ETS/DOS targets and wanting modern Windows tooling.

It supports breakpoints, stepping, stack/locals, registers, memory, threads,
VGA screen capture, and the original vendor image loader. Vendor binaries are
not redistributed; users supply their own licensed ETS installation and target
symbols.

I suspect this may be useful to exactly one person, which is why I am sharing it
to check.

https://github.com/JMRibault-Perso/ETS-Support-for-modern-debugger

## Posting notes

- Do not cross-post the promotional version into a highly technical subreddit.
- In self-promotion-sensitive communities, lead with the reverse-engineering or
  preservation story and disclose that it is your project.
- Read the current sidebar/moderation rules before posting.
- Use screenshots or a short GIF of real source breakpoints/stack/locals.
- Do not claim complete VS6 compatibility, hardware safety, or official vendor
  support.
