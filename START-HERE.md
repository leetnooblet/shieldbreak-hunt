# Start Here — Hunting ShieldBreak in Plain Language

You do not need to reverse-engineer anything to use this. ShieldBreak is an
attack that abuses your antivirus itself, and it leaves one footprint that
is very hard to hide. This page tells you where to look.

## First: what happened, in one paragraph

Microsoft fixed a Defender flaw in July 2026. In August, a researcher
showed the fix did not close the underlying hole: by tricking Defender
while it scans a file, an attacker who already has a small foothold on a
machine can walk away with SYSTEM — the highest level of control Windows
has. There is no patch for this bypass yet. What you *can* do today is
watch for the one thing the attack produces that normal software doesn't,
and harden the machine so the final step fails.

## Hunt 1 — Defender should never launch a shell

**Where to look:** your process-creation logs (Sysmon Event ID 1, if you
forward it). Find any case where the **parent process is `MsMpEng.exe`**
(that's Defender's engine) and the **child is a shell**: `conhost.exe`,
`cmd.exe`, or `powershell.exe` — running as **SYSTEM**.

**Why it matters:** Defender's job is scanning files. It never needs to
open a command shell, and in a healthy environment it doesn't. The
ShieldBreak chain ends exactly this way — Defender's trusted process ends
up parent to a SYSTEM shell — which makes this the clearest "drop
everything and look" signal in this whole package.

**What a hit means:** something made Defender spawn a shell with the
highest privileges on the box. Treat it as a likely compromise of that
machine until you've explained it. Check what the shell ran, what else
happened on the machine in the same minutes, and whether Hunt 2 also hits.

**What it does not mean by itself:** very rarely, unusual management tools
produce strange process family trees. One hit is an investigation, not a
verdict — but it is never something to wave away.

## Hunt 2 — A file that should not exist

**Where to look:** file-creation events (Sysmon Event ID 11, if you
collect it) and your file integrity monitoring, for:

```
C:\Windows\system32\phoneinfo.dll
```

**Why it matters:** that file does not exist on a normal Windows install.
The attack plants it in `system32` because a built-in Windows component
(Windows Error Reporting) will load it if it's there. There is no ordinary
reason for it to appear.

**What a hit means:** if this file shows up, especially anywhere near a
Hunt 1 hit or an unexpected run of the `QueueReporting` task (Hunt 3),
assume the machine is compromised and start your incident process.

## Hunt 3 — The task that pulls the trigger

**Where to look:** scheduled-task activity for the built-in
**`QueueReporting`** task, and executions of `wermgr.exe -upload`, outside
their normal rhythm.

**Why it matters:** the attack runs this task on purpose — it's the step
that causes Windows Error Reporting to load the planted file. Legitimate
runs happen too (it uploads error reports), so this hunt corroborates the
other two rather than standing alone.

## If you find something

1. **Isolate the machine** from the network while you assess, per your
   incident-response plan.
2. **Preserve the timeline:** the process-creation record, the
   `phoneinfo.dll` file (hash it, don't just delete it), and what ran
   before the shell appeared — the attacker needed a foothold first, and
   finding it matters.
3. **Treat the machine as fully compromised.** SYSTEM was available;
   rebuilding beats cleaning.
4. **Check the user's other access.** The foothold usually came from a
   phished or reused credential — reset it and look for the same account
   elsewhere.

## Hardening, while you wait for a patch

- **Turn on application allowlisting in *enforced* mode** (WDAC or
  AppLocker). Many environments run it in audit mode and believe they're
  protected; audit mode only watches. Enforcement can break the attack's
  final step even when everything before it works.
- **Keep local admin rights rare.** This attack upgrades a foothold; fewer
  footholds and lower starting privileges mean fewer machines where it
  matters.
- **Don't close the July patch item.** The RoguePlanet fix (CVE-2026-50656)
  is still worth having — it just isn't the end of this story.

## Where to go next

`docs/hunt.md` has the technical version: example Wazuh rule skeletons and
Sigma-style logic for both hunts, the telemetry you need to actually have
them, and tuning notes. Read the status notes in `README.md` first — this
is a hunt procedure, not a finished detection.
