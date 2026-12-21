# The ShieldBreak Hunts — Technical Detail

Generic hunt logic for the ShieldBreak Defender-abuse chain on Windows
endpoints forwarding Sysmon to Wazuh. All rule skeletons use placeholder
IDs (`1005xx`) — assign IDs from your own local range. Field names below
are the usual Wazuh decodings of Sysmon events (`data.win.eventdata.*`);
verify them against your own decoder output before use.

**Status reminder:** this is a hunt procedure derived from the published
exploit chain and analyst reporting. It is not validated against a live
ShieldBreak execution and is not baselined. See `README.md`.

## Telemetry prerequisites

| Hunt | Minimum telemetry | Notes |
|---|---|---|
| 1 — MsMpEng lineage | Sysmon Event ID 1 with image, parent image, **and user**, forwarded to Wazuh | The user field is what separates "a shell" from "a SYSTEM shell" |
| 2 — `phoneinfo.dll` | Sysmon Event ID 11 (file create) covering `C:\Windows\System32`, or FIM with realtime alerting on that path | Sysmon configs often scope file-create rules narrowly — check yours includes System32 |
| 3 — QueueReporting | Sysmon Event ID 1 (`wermgr.exe`), and/or Task Scheduler Operational log (Event ID 106/200) forwarded | Corroboration only; legitimate runs are common |

## The chain, mapped to evidence

From the published walkthrough (Dormann, via the source post):

1. Attacker plants an **EICAR test file** to attract a Defender scan.
2. **Object Manager symlinks** redirect the scan path toward `system32`.
3. **CLFS** manipulation swaps content mid-scan (cfapi cloud hydration),
   placing attacker content at `C:\Windows\system32\phoneinfo.dll`.
4. Attacker invokes the **`QueueReporting`** scheduled task →
   `wermgr.exe -upload` runs with highest privileges.
5. `wer.dll` loads `phoneinfo.dll`; attacker code executes and spawns
   **`conhost.exe` as SYSTEM**, with the Defender engine process in its
   ancestry — reported in the source post as parent `MsMpEng.exe`.

Steps 1–3 are difficult to observe with commodity telemetry. Steps 4–5 are
not. The hunts below concentrate on 4–5 and on the planted file, which is
the durable artifact of step 3.

---

## Hunt 1 — `MsMpEng.exe` → shell, as SYSTEM

### The artifact

Sysmon Event ID 1 (process creation) where:

- `ParentImage` ends with `\MsMpEng.exe`, **and**
- `Image` ends with one of `\conhost.exe`, `\cmd.exe`, `\powershell.exe`
  (add `\pwsh.exe`, `\wscript.exe`, `\cscript.exe`, `\mshta.exe` in a
  broader variant), **and**
- `User` is `NT AUTHORITY\SYSTEM`.

Analysts reviewing the exploit identified this shape as the highest-
fidelity indicator available: it should not occur in a healthy
environment.

### Example Wazuh rule skeleton (illustrative — adapt and test)

```xml
<group name="shieldbreak,hunt,">
  <!-- Defender engine parenting a shell. Placeholder ID: assign from
       your local range. -->
  <rule id="100510" level="12">
    <field name="data.win.system.eventID">^1$</field>
    <field name="data.win.eventdata.parentImage">\\MsMpEng\.exe$</field>
    <field name="data.win.eventdata.image">\\(conhost|cmd|powershell|pwsh|mshta)\.exe$</field>
    <description>ShieldBreak hunt: MsMpEng.exe parented a shell process</description>
  </rule>
  <!-- SYSTEM-user child raises the same hit to critical. -->
  <rule id="100511" level="15">
    <if_sid>100510</if_sid>
    <field name="data.win.eventdata.user">SYSTEM</field>
    <description>ShieldBreak hunt: MsMpEng.exe parented a SYSTEM shell</description>
  </rule>
</group>
```

### Sigma-style logic

```yaml
title: Defender Engine Spawning a Shell
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  parent:
    ParentImage|endswith: '\MsMpEng.exe'
  image:
    Image|endswith:
      - '\conhost.exe'
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\mshta.exe'
  condition: parent and image
falsepositives:
  - Rare management or security tooling with unusual process parentage (verify in your environment)
level: critical
tags:
  - attack.privilege_escalation
  - attack.defense_evasion
```

### Tuning

- Start alert-only and review every hit by hand for the first weeks; the
  expected volume is near zero, which is precisely the pattern's value.
- If a hit turns out to be your own tooling, allowlist that specific
  parent/child/host combination — do not broaden the exclusion to the
  pattern itself.

---

## Hunt 2 — `phoneinfo.dll` appears in System32

### The artifact

`C:\Windows\system32\phoneinfo.dll` **does not exist by default** on
Windows. Its creation is therefore a high-signal event regardless of what
created it. Windows Error Reporting's `wer.dll` explicitly loads this DLL
if present — that is the mechanism the chain abuses, and it is also why
the file is worth watching beyond this one exploit.

### Sysmon / Wazuh shape

- Sysmon Event ID 11 (file create), `TargetFilename` ends with
  `\System32\phoneinfo.dll` — alert at high level, any creator process.
- FIM (Wazuh syscheck) realtime coverage of `C:\Windows\System32` will
  also surface it, at whatever latency your FIM reporting runs.

### Sigma-style logic

```yaml
title: phoneinfo.dll Created in System32
status: experimental
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|endswith: '\System32\phoneinfo.dll'
  condition: selection
falsepositives:
  - None known in default Windows installations; the file is not part of a stock image
level: high
tags:
  - attack.persistence
  - attack.privilege_escalation
```

---

## Hunt 3 — `QueueReporting` invoked on demand (corroboration)

The chain triggers the built-in `QueueReporting` task so that
`wermgr.exe -upload` executes and loads the planted DLL. Legitimate
invocations occur (error-report uploads), so treat this as a *join*, not a
standalone alert: a manual or scripted `QueueReporting` run within minutes
of a Hunt 2 file creation, or on a host with a Hunt 1 hit, substantially
raises confidence. Sources: Sysmon Event ID 1 for `wermgr.exe`, Task
Scheduler Operational log events for the task, or `schtasks` invocation
command lines.

Also worth a low-severity watch, per the source post: unexpected Object
Manager symlink creation targeting system directories and anomalous CLFS
activity coinciding with a Defender scan. Both are hard to collect with
default telemetry; listed here so the gap is explicit rather than silent.

---

## Testing your adaptation

Test with **inert shapes only**: on an isolated test machine, use a
harmless stand-in process renamed to match the parent/child *names* and
confirm the rule fires on the lineage shape, and create an empty file at
the watched path to confirm Hunt 2 — then remove both. Do not run the
actual exploit or any researcher's proof-of-concept on a production
endpoint "to see if the alert works." Verify a benign control (Defender
scanning normally, which produces no shell child) does **not** fire Hunt 1
before you call the pattern working in your environment.

## Sources

- InsomniSec, "ShieldBreak: A Zero-Day That Turns Microsoft Defender Into
  an Attacker's Way In" (Aug 13, 2026) —
  https://insomnisec.com/posts/2026-08-13-shieldbreak-defender-patch-bypass_v2/
- Kevin Beaumont's ShieldBreak hunting queries for Microsoft Defender for
  Endpoint (ThreatHunting GitHub repository, linked from the source post).
