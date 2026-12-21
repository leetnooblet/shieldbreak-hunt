# ShieldBreak Hunt — When Defender's Own Process Spawns a SYSTEM Shell

A defensive **hunt procedure** for **ShieldBreak**, a local privilege
escalation that abuses Microsoft Defender itself, written for security
staff at small organizations — in particular K-12 school district (PSU)
cybersecurity teams running Windows endpoints with Sysmon forwarded to
Wazuh.

## What ShieldBreak is, in plain terms

In July 2026 Microsoft patched **RoguePlanet (CVE-2026-50656)**, a flaw that
let a local attacker trick Defender's engine into giving them SYSTEM-level
access. In August 2026, a researcher published **ShieldBreak**: a working
bypass proving the patch closed one path into the weakness, not the
weakness itself — demonstrated on machines with the RoguePlanet patch
already installed.

ShieldBreak works through Defender's cloud-delivered scanning (the Cloud
Filter API, cfapi). In outline: the attacker plants a harmless test file to
get Defender's attention, manipulates the scan's path with Object Manager
symlinks, swaps file contents mid-scan using CLFS so attacker content lands
at `C:\Windows\system32\phoneinfo.dll` — a file that **does not exist by
default** on Windows — then triggers the built-in `QueueReporting`
scheduled task. Windows Error Reporting loads `phoneinfo.dll` if present,
and the attacker's code runs, spawning a shell with **SYSTEM** privileges.

Key facts:

- **Type:** local privilege escalation. The attacker needs a foothold first
  (phishing, a compromised account, another flaw) — ShieldBreak is the
  second stage that turns a small foothold into full control.
- **No CVE of its own, and no patch** as of the source post (Aug 13, 2026).
  Microsoft's public position at the time was that it was investigating.
- **Defender must be on.** The chain requires Defender actively scanning,
  including cloud-delivered protection. That is not a reason to turn
  Defender off — it is a reason to watch what Defender's process does.
- **Confirmed scope per independent researchers:** Windows 11 25H2 and
  Windows Server 2025; Windows 10 and its server editions described as
  vulnerable. Multiple independent analysts reproduced the exploit.

## The one hunt that matters most

Of everything in this package, one indicator stands far above the rest —
flagged by the analysts who reviewed the exploit as the highest-fidelity
signal available:

> **An interactive shell or scripting host — `conhost.exe`, `cmd.exe`, or
> `powershell.exe` — running as SYSTEM, whose parent process is
> `MsMpEng.exe` (Defender's engine).**

That parent-child relationship should not occur in a healthy environment.
Defender scans files; it does not spawn shells. If you build only one hunt
from this package, build that one.

Supporting watches, in rough order of value:

- **Creation of `C:\Windows\system32\phoneinfo.dll`** — the file does not
  exist by default, so its appearance in `system32` is suspicious on its
  own.
- **Unexpected invocation of the `QueueReporting` scheduled task**
  (`wermgr.exe -upload`), especially outside normal error-reporting
  patterns.
- **Unusual Object Manager symlink creation** pointing into system
  directories, and **anomalous CLFS activity** coinciding with a Defender
  scan — harder to collect, useful corroboration if you have it.

## What this package gives you

- **START-HERE.md** — the hunts in plain language: where to look first,
  and what a hit means.
- **docs/hunt.md** — the technical version: Sysmon/Wazuh logic for the
  MsMpEng lineage hunt, the `phoneinfo.dll` watch, telemetry prerequisites,
  and tuning notes.

## Hardening while there is no patch

- **Application allowlisting in enforced mode** (WDAC or AppLocker) is the
  strongest available mitigation cited by analysts: the chain ends with
  attacker code executing as a trusted system component, and an enforced
  allowlist can stop that final step even if the earlier steps succeed.
  Audit mode is not enforcement — check which mode you are actually in.
- **Least privilege.** ShieldBreak escalates an existing foothold; the less
  privilege attackers start with, the more they must chain.
- **Do not treat the RoguePlanet patch as closure.** If your team applied
  the July 2026 fix for CVE-2026-50656 and closed the item, reopen it —
  ShieldBreak's entire premise is that the underlying weakness remains.
- **Track the vendor fix** and apply it promptly when it lands.

## Honest status — read this before you rely on anything here

This is a **hunt procedure, not a validated detection pack**:

- The MsMpEng-lineage pattern is derived from the published exploit chain
  and analyst reporting. It has **not** been validated against a real
  ShieldBreak execution in the environment this package was written in,
  and it has not been baselined against production traffic.
- The pattern is high-fidelity *by construction* — the parent-child shape
  is not something legitimate software produces — but "should not occur"
  is a claim about normal environments, and yours may have exceptions
  (management tooling that abuses odd parentage is the classic one). Run
  it alert-only, look at what it catches, and tune before it pages anyone.
- Absence of hits is not proof of absence: the hunt only sees what your
  telemetry forwards. If Sysmon process creation with parent information
  is not collected, you do not have this hunt, whatever your rules say.

## Sources

- InsomniSec, **"ShieldBreak: A Zero-Day That Turns Microsoft Defender
  Into an Attacker's Way In"** (Aug 13, 2026) —
  https://insomnisec.com/posts/2026-08-13-shieldbreak-defender-patch-bypass_v2/
- Kevin Beaumont's Microsoft Defender for Endpoint hunting queries for
  ShieldBreak, in his ThreatHunting GitHub repository (linked from the
  source post) — if you run MDE, start there as well.
- Exploit chain walkthrough as described by Will Dormann, quoted in the
  source post.

## License

See `LICENSE`. In short: free for personal, educational, and internal
defensive use; no redistribution or commercial use without permission.
