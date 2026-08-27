# Splunk Detection Queries — SOC Incident Investigation Lab

**Analyst:** Cristian Benjamín Albuja Izurieta
**SIEM:** Splunk Enterprise 10.4.0 (Windows 11 ARM64 — `WIN-PQCPKD9AAN5` / 192.168.64.20)
**Index:** `win_logs` | **Sourcetype:** `WinEventLog:Security`
**Incident window:** 2026-06-27 → 2026-06-28
**Framework applied:** MITRE ATT&CK v15 (Enterprise)

---

## 1. Purpose and scope

This document contains the detection logic used to identify the five ATT&CK techniques
emulated in this lab. Every query is written against the **native Windows Security Event
Log** only — there is **no Sysmon** in this environment (see
[`setup/README.md`](../setup/README.md) for the ARM64/QEMU constraint). That constraint
shaped the detection engineering: where a Sysmon-based rule would key on Event ID 1
(`ProcessCreate`) with hashes and parent-process integrity, these rules key on **Event ID
4688** with command-line auditing enabled, and accept the loss of hash/imphash telemetry.

Each detection is documented with:

| Section | What it answers |
|---|---|
| Metadata | ATT&CK ID, tactic, severity, data source, confidence |
| Hunting query | Broad query for manual investigation / threat hunting |
| Alerting query | Tuned query suitable for a scheduled saved search |
| Detection logic | *Why* this logic catches the technique |
| Known false positives | Legitimate activity that trips the same logic |
| Tuning guidance | How to suppress the FP without blinding the detection |
| Triage pointer | Link to the corresponding playbook |

---

## 2. Data source prerequisites

These queries return nothing unless the following audit configuration is active on the
target host. Full commands are in [`setup/README.md`](../setup/README.md).

| Requirement | Why it matters | Feeds Event ID |
|---|---|---|
| `auditpol /set /subcategory:"Process Creation" /success:enable` | Enables process creation auditing | 4688 |
| GPO: *Administrative Templates → System → Audit Process Creation → Include command line in process creation events* = **Enabled** | **Without this, `CommandLine` is empty and every command-line detection below fails silently** | 4688 |
| `auditpol /set /subcategory:"Logon" /failure:enable` | Failed logon capture | 4625 |
| `auditpol /set /subcategory:"Other Object Access Events" /success:enable` | Scheduled task creation is logged under Object Access, **not** under Detailed Tracking | 4698 |
| `auditpol /set /subcategory:"User Account Management" /success:enable` | Account creation/enable/password reset | 4720, 4722, 4724, 4738 |
| `auditpol /set /subcategory:"Security Group Management" /success:enable` | Local group membership changes | 4732 |

> **Detection engineering note — the silent-failure trap.** Event 4688 is generated even
> when command-line auditing is disabled; the event simply lacks the `CommandLine` field.
> A rule written against `CommandLine` will therefore return zero results and *look*
> healthy. Validate the pipeline before trusting the silence:
>
> ```spl
> index=win_logs sourcetype="WinEventLog:Security" EventCode=4688 earliest=-24h
> | eval cmdline_present=if(isnull(CommandLine) OR CommandLine="", "MISSING", "OK")
> | stats count by cmdline_present
> ```

---

## 3. Field-naming convention

Splunk exposes different field names depending on whether the Windows event input is
configured with `renderXml = true` or `false`. This lab uses **`renderXml = true`**, so the
queries below use the raw EVTX XML `Data Name=` attributes. If you run them on an
instance using the classic (non-XML) parser, translate the field names first:

| This lab (`renderXml = true`) | Classic parser (`renderXml = false`) | Splunk CIM (Splunk_TA_windows) |
|---|---|---|
| `CommandLine` | `Process_Command_Line` | `process` |
| `NewProcessName` | `New_Process_Name` | `process_name` |
| `ParentProcessName` | `Creator_Process_Name` | `parent_process_name` |
| `SubjectUserName` | `Account_Name` (first occurrence) | `user` |
| `TargetUserName` | `Account_Name` (second occurrence) | `user` |
| `SubjectLogonId` | `Logon_ID` | `session_id` |
| `IpAddress` | `Source_Network_Address` | `src_ip` |
| `LogonType` | `Logon_Type` | `logon_type` |
| `TaskName` / `TaskContent` | `Task_Name` / `Task_Content` | n/a |

The `Account_Name` ambiguity in the classic parser (the same label appears twice in a 4688
event — once for the subject, once for the target) is the main reason this lab standardises
on XML rendering.

---

## 4. Severity rubric

| Severity | Definition used in this lab | SLA (target) |
|---|---|---|
| **CRITICAL** | Confirmed persistence, privilege escalation, or account creation by a non-admin actor. Assume compromise. | Triage < 15 min, escalate to Tier 2 |
| **HIGH** | Strong attacker-technique signal requiring analyst decision (obfuscated execution, credential attack) | Triage < 30 min |
| **MEDIUM** | Dual-use activity; malicious only in context (discovery commands) | Triage < 4 h |
| **LOW** | Informational / correlation fuel only | Batch review |

---

# 5. Detections

---

## D-001 — T1059.001: PowerShell Execution with Obfuscation / Evasion Flags

| | |
|---|---|
| **ATT&CK Technique** | [T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| **Tactic** | Execution (TA0002) |
| **Severity** | HIGH |
| **Data source** | Windows Security Event Log — Event ID 4688 |
| **Detection confidence** | High (behavioural, scored) |
| **Validated in lab** | Yes — 2026-06-27 |
| **Triage playbook** | [`07-alert-triage-playbooks/T1059.001-powershell.md`](../07-alert-triage-playbooks/T1059.001-powershell.md) |

### Hunting query — all PowerShell process creations

Use this first to establish the baseline of what "normal" PowerShell looks like on the host
before tuning the alert.

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4688
    (NewProcessName="*\\powershell.exe" OR NewProcessName="*\\pwsh.exe")
| table _time, ComputerName, SubjectUserName, ParentProcessName, NewProcessName, CommandLine, TokenElevationType
| sort - _time
```

### Alerting query — weighted evasion-flag scoring

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4688
    (NewProcessName="*\\powershell.exe" OR NewProcessName="*\\pwsh.exe" OR CommandLine="*powershell*")
| eval cl = lower(CommandLine)
| eval score = 0
    + if(like(cl,"%-nop%")        OR like(cl,"%-noprofile%"),        2, 0)
    + if(like(cl,"%-w hidden%")   OR like(cl,"%windowstyle hidden%"), 3, 0)
    + if(like(cl,"%-enc%")        OR like(cl,"%encodedcommand%"),    4, 0)
    + if(like(cl,"%bypass%")      OR like(cl,"%-ep unrestricted%"),  3, 0)
    + if(like(cl,"%downloadstring%") OR like(cl,"%downloadfile%")
      OR like(cl,"%invoke-webrequest%") OR like(cl,"%iex%")
      OR like(cl,"%invoke-expression%"),                            4, 0)
    + if(like(cl,"%-noni%")       OR like(cl,"%noninteractive%"),    1, 0)
    + if(like(cl,"%frombase64string%"),                             4, 0)
| where score >= 3
| eval severity = case(score >= 8, "CRITICAL", score >= 5, "HIGH", true(), "MEDIUM")
| eval mitre_technique = "T1059.001", mitre_tactic = "Execution"
| table _time, ComputerName, SubjectUserName, SubjectLogonId, ParentProcessName,
        NewProcessName, CommandLine, score, severity, mitre_technique
| sort - score, - _time
```

### Detection logic

Individual PowerShell flags are common in legitimate automation; the **combination** is not.
`-nop -w hidden` together means *"run without loading the user profile, and show no window"* —
there is no operational reason for an interactive administrator to hide their own console.
Scoring rather than a flat `OR` match keeps the rule sensitive to the combination while
letting a single benign flag (e.g. `-nop` alone, score 2) fall below the threshold of 3.

Weights reflect attacker intent, not just rarity:
- **`-enc` / `FromBase64String` (4)** — base64 encoding exists to defeat command-line inspection. Nothing else.
- **`DownloadString` / `IEX` (4)** — fileless stager pattern; ties directly to T1105 Ingress Tool Transfer.
- **`-w hidden` (3)** — deliberate concealment from the interactive user.
- **`bypass` (3)** — execution-policy evasion.
- **`-nop` (2)** — evasion of profile-based logging/controls, but also used by legitimate scheduled jobs.

**Lab observation:** the emulated command
`powershell -nop -w hidden -c "Write-Host 'Simulated attack T1059.001'"`
scores **5 → HIGH** (`-nop` 2 + `-w hidden` 3), which is the intended outcome: the
*wrapper* is malicious-looking even though the payload is benign. This is exactly how a real
detection behaves against a stager whose payload has not yet been decoded.

### Known false positives

| Legitimate source | Why it trips the rule | Score |
|---|---|---|
| SCCM / Intune management scripts | Frequently invoked as `-NoProfile -ExecutionPolicy Bypass` | 5 |
| Chocolatey / winget package installers | `-NoProfile -ExecutionPolicy Bypass -Command` | 5 |
| Scheduled backup or inventory jobs | `-NonInteractive -NoProfile -WindowStyle Hidden` | 6 |
| Developer CI runners on a workstation | `-NoProfile` + `Invoke-WebRequest` for dependency pulls | 6 |

### Tuning guidance

Do **not** raise the score threshold to suppress these — that blinds the rule to the same
flags used maliciously. Instead, filter on *provenance*, which an attacker cannot easily forge:

```spl
| search NOT (ParentProcessName="*\\ccmexec.exe" OR ParentProcessName="*\\msiexec.exe")
| search NOT (SubjectUserName="svc_backup" AND like(cl,"%\\scripts\\nightly_backup.ps1%"))
```

Detailed TP/FP separation is in
[`08-false-positive-analysis/README.md`](../08-false-positive-analysis/README.md).

### Known gaps

- No Sysmon ⇒ no image hash, no `ParentImage` integrity level, no `OriginalFileName`.
  A renamed `powershell.exe` (e.g. `svchost-update.exe`) evades the `NewProcessName` clause;
  the `CommandLine="*powershell*"` clause is the partial compensating control.
- PowerShell Script Block Logging (Event ID 4104, `Microsoft-Windows-PowerShell/Operational`)
  is **not** collected in this lab. That is the single highest-value addition for closing the
  decoded-payload gap — it logs the *deobfuscated* script body.

---

## D-002 — T1018 / T1016: Remote System and Network Configuration Discovery

| | |
|---|---|
| **ATT&CK Technique** | [T1018 — Remote System Discovery](https://attack.mitre.org/techniques/T1018/) (primary), [T1016 — System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/) (secondary) |
| **Tactic** | Discovery (TA0007) |
| **Severity** | MEDIUM |
| **Data source** | Windows Security Event Log — Event ID 4688 |
| **Detection confidence** | Medium (highly dual-use) |
| **Validated in lab** | Yes — 2026-06-27 |
| **Triage playbook** | [`07-alert-triage-playbooks/T1018-discovery.md`](../07-alert-triage-playbooks/T1018-discovery.md) |

> **Technique attribution note.** The three commands emulated in this lab do not all map to
> T1018. `net view /all` and `arp -a` enumerate *remote* hosts (T1018); `ipconfig /all`
> enumerates the *local* network configuration (T1016). They are detected by one rule
> because they are executed as one behavioural burst, but they are labelled separately in the
> output so the ATT&CK mapping in the incident report stays accurate.

### Hunting query — classify every discovery command

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4688
| eval cl = lower(CommandLine)
| eval recon_cmd = case(
    like(cl,"%net view%"),                          "net view",
    like(cl,"%net group%") OR like(cl,"%net user%"),"net user/group",
    like(cl,"%arp -a%")    OR like(cl,"%arp.exe%"), "arp",
    like(cl,"%ipconfig%"),                          "ipconfig",
    like(cl,"%nltest%"),                            "nltest",
    like(cl,"%netstat%"),                           "netstat",
    like(cl,"%nbtstat%"),                           "nbtstat",
    like(cl,"%systeminfo%"),                        "systeminfo",
    like(cl,"%whoami%"),                            "whoami",
    like(cl,"%route print%"),                       "route print",
    true(),                                          null())
| where isnotnull(recon_cmd)
| eval mitre_technique = case(
    recon_cmd IN ("net view","arp","nltest","nbtstat"), "T1018",
    recon_cmd IN ("ipconfig","netstat","route print"),  "T1016",
    recon_cmd IN ("net user/group"),                    "T1087.001",
    recon_cmd IN ("systeminfo"),                        "T1082",
    recon_cmd IN ("whoami"),                            "T1033",
    true(),                                             "T1018")
| table _time, ComputerName, SubjectUserName, SubjectLogonId, recon_cmd, mitre_technique, CommandLine
| sort - _time
```

### Alerting query — burst detection (the actual signal)

A single `ipconfig` is noise. **Three different discovery commands from one logon session
inside ten minutes** is an operator orienting themselves on a host.

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4688
| eval cl = lower(CommandLine)
| eval recon_cmd = case(
    like(cl,"%net view%"), "net view",
    like(cl,"%net group%") OR like(cl,"%net user%"), "net user/group",
    like(cl,"%arp -a%") OR like(cl,"%arp.exe%"), "arp",
    like(cl,"%ipconfig%"), "ipconfig",
    like(cl,"%nltest%"), "nltest",
    like(cl,"%netstat%"), "netstat",
    like(cl,"%nbtstat%"), "nbtstat",
    like(cl,"%systeminfo%"), "systeminfo",
    like(cl,"%whoami%"), "whoami",
    true(), null())
| where isnotnull(recon_cmd)
| bin _time span=10m
| stats dc(recon_cmd) as distinct_cmds,
        values(recon_cmd) as commands,
        count as total_executions,
        values(ParentProcessName) as parent_processes
        by _time, ComputerName, SubjectUserName, SubjectLogonId
| where distinct_cmds >= 3
| eval severity = case(distinct_cmds >= 5, "HIGH", true(), "MEDIUM")
| eval mitre_technique = "T1018", mitre_tactic = "Discovery"
| sort - distinct_cmds, - _time
```

### Detection logic

Discovery commands are built-in, unsigned-by-nature, and used daily by helpdesk staff, so
per-command detection produces unmanageable noise. Three properties separate adversary
discovery from administration:

1. **Density** — an attacker runs several *different* enumeration commands back-to-back;
   an admin runs *one* to answer *one* question.
2. **Session cohesion** — grouping by `SubjectLogonId` (not just username) ties the burst to
   a single shell session, which survives the case of a shared service account.
3. **Parent process** — discovery spawned by `explorer.exe` is a human at a keyboard;
   discovery spawned by `powershell.exe`, `wscript.exe`, `winword.exe` or an unknown binary
   is scripted, and scripted enumeration on a workstation is rarely benign.

`dc(recon_cmd)` (distinct commands) rather than `count` matters: `ping` executed 40 times in
a sweep is one distinct command, while `net view` + `arp` + `ipconfig` is three — the latter
is the orientation pattern, and the former is better caught by D-002's network-side twin in
the Wireshark analysis.

### Known false positives

| Legitimate source | Pattern |
|---|---|
| Helpdesk troubleshooting a connectivity ticket | `ipconfig /all` → `ping` → `nslookup` → `arp -a`, parent `cmd.exe` from `explorer.exe`, during business hours |
| Login scripts / GPO startup scripts | Run as SYSTEM at logon, identical command set every day, parent `gpscript.exe` |
| Asset-inventory agents | `systeminfo` + `ipconfig` on a fixed schedule |
| VPN client diagnostics | `route print` + `ipconfig` on connect |

### Tuning guidance

```spl
| search NOT (SubjectUserName="SYSTEM" AND parent_processes="*\\gpscript.exe")
| search NOT (SubjectUserName IN ("helpdesk01","helpdesk02") AND date_hour>=8 AND date_hour<=18)
```

Time-of-day is a weak control on its own (attackers work business hours deliberately) — use
it to *lower severity*, never to drop the event.

---

## D-003 — T1110: Brute Force — Failed Logon Volume

| | |
|---|---|
| **ATT&CK Technique** | [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Tactic** | Credential Access (TA0006) |
| **Severity** | HIGH |
| **Data source** | Windows Security Event Log — Event ID 4625 |
| **Detection confidence** | High |
| **Validated in lab** | Yes — 2026-06-27 |
| **Triage playbook** | [`07-alert-triage-playbooks/T1110-brute-force.md`](../07-alert-triage-playbooks/T1110-brute-force.md) |

### Hunting query — decoded failure reasons

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4625
| eval src = coalesce(IpAddress, WorkstationName, "LOCAL")
| eval failure_reason = case(
    lower(SubStatus)=="0xc000006a", "Bad password (account EXISTS)",
    lower(SubStatus)=="0xc0000064", "Username does not exist",
    lower(SubStatus)=="0xc0000234", "Account locked out",
    lower(SubStatus)=="0xc0000072", "Account disabled",
    lower(SubStatus)=="0xc0000070", "Workstation restriction",
    lower(SubStatus)=="0xc0000193", "Account expired",
    lower(SubStatus)=="0xc0000071", "Password expired",
    lower(SubStatus)=="0xc000015b", "Logon type not granted",
    true(), SubStatus)
| eval logon_type_desc = case(
    LogonType=="2",  "Interactive (console)",
    LogonType=="3",  "Network (SMB/share)",
    LogonType=="4",  "Batch",
    LogonType=="5",  "Service",
    LogonType=="7",  "Unlock",
    LogonType=="8",  "NetworkCleartext",
    LogonType=="9",  "NewCredentials (runas /netonly)",
    LogonType=="10", "RemoteInteractive (RDP)",
    LogonType=="11", "CachedInteractive",
    true(), LogonType)
| table _time, ComputerName, TargetUserName, src, logon_type_desc, failure_reason, ProcessName
| sort - _time
```

### Alerting query — threshold with spray/brute discrimination

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4625
| eval src = coalesce(IpAddress, WorkstationName, "LOCAL")
| eval bad_password = if(lower(SubStatus)=="0xc000006a", 1, 0)
| eval bad_username = if(lower(SubStatus)=="0xc0000064", 1, 0)
| bin _time span=5m
| stats count as failed_attempts,
        dc(TargetUserName) as accounts_targeted,
        values(TargetUserName) as target_accounts,
        sum(bad_password) as existing_account_fails,
        sum(bad_username) as nonexistent_account_fails,
        values(LogonType) as logon_types,
        min(_time) as first_attempt, max(_time) as last_attempt
        by _time, ComputerName, src
| where failed_attempts >= 5
| eval attack_pattern = case(
    accounts_targeted >= 5, "PASSWORD SPRAYING (many accounts, few passwords)",
    accounts_targeted >= 2, "Multi-account brute force",
    true(),                 "Single-account brute force")
| eval velocity_per_min = round(failed_attempts / (((last_attempt - first_attempt) / 60) + 1), 1)
| eval severity = case(
    velocity_per_min >= 10, "CRITICAL",
    failed_attempts >= 10,  "HIGH",
    true(),                 "HIGH")
| eval mitre_technique = "T1110", mitre_tactic = "Credential Access"
| table _time, ComputerName, src, failed_attempts, accounts_targeted, target_accounts,
        existing_account_fails, nonexistent_account_fails, velocity_per_min,
        attack_pattern, logon_types, severity
| sort - failed_attempts
```

### Companion query — failed burst followed by SUCCESS (the escalation trigger)

Volume of failures is a *nuisance*; failures **followed by a success from the same source**
is a *breach*. This is the query that decides whether the incident escalates to Tier 2.

```spl
index=win_logs sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval src = coalesce(IpAddress, WorkstationName, "LOCAL")
| bin _time span=15m
| stats count(eval(EventCode=4625)) as failures,
        count(eval(EventCode=4624)) as successes,
        min(eval(if(EventCode=4625,_time,null()))) as first_failure,
        max(eval(if(EventCode=4624,_time,null()))) as success_time,
        values(LogonType) as logon_types
        by _time, ComputerName, TargetUserName, src
| where failures >= 5 AND successes > 0 AND success_time > first_failure
| eval seconds_to_compromise = round(success_time - first_failure, 0)
| eval severity = "CRITICAL"
| eval mitre_technique = "T1110 → T1078", note = "Possible successful credential attack — ESCALATE"
| table _time, ComputerName, TargetUserName, src, failures, successes,
        seconds_to_compromise, logon_types, severity, note
```

### Detection logic

The threshold of **5 failures in 5 minutes** was chosen against the lab baseline, not copied
from a template: normal user mistyping produces 1–3 failures before a successful logon or a
password-reset call, and the Windows default lockout policy (10 attempts) sits above it — a
threshold of 5 fires *before* lockout, giving the analyst a chance to act while the account is
still usable by its owner.

`SubStatus` is the field that carries the real intelligence:
- **`0xC000006A` (bad password)** — the attacker has a *valid username*. Higher risk: half the
  credential pair is already known, and this is what a targeted brute force looks like.
- **`0xC0000064` (user does not exist)** — the attacker is *guessing usernames*. Lower
  immediate risk, but a strong indicator of an unauthenticated external actor with no prior
  enumeration — and a reliable signal that this is not a legitimate user mistyping, because a
  real employee knows their own username.

Splitting these two counts in the alert output lets the analyst answer *"is the attacker
inside or outside the account namespace?"* without opening a single raw event.

`dc(TargetUserName)` separates the two credential-attack shapes: many passwords against one
account (brute force) versus one password against many accounts (spraying, which stays under
lockout thresholds by design and is invisible to a per-account rule).

### Lab-specific caveat — localhost source IP

The emulation used `net use \\localhost\IPC$ /user:fakeuser wrongpassword`, executed on the
target itself. Windows populates `IpAddress` as `127.0.0.1` (or `::1`) and `WorkstationName`
as the local hostname for loopback SMB authentication — **not** as the Kali attacker IP
(192.168.64.18). Any query that groups only on `IpAddress` and expects an external address
will therefore mis-attribute the source in this lab. That is why `src` is built with
`coalesce(IpAddress, WorkstationName, "LOCAL")` and why network-layer corroboration from the
[Wireshark captures](../network-analysis/) is part of the triage playbook rather than an
afterthought.

### Known false positives

| Legitimate source | Distinguishing trait |
|---|---|
| User forgot password after a policy-forced change | 2–4 failures, `0xC000006A`, single account, **followed by a 4624 success or a helpdesk reset (4724)**; source = the user's own workstation |
| Cached credentials on a phone/tablet after password change | Steady low-rate failures over hours from one device, LogonType 3, one account |
| Stale mapped drive or service account with an old password | Perfectly periodic failures (e.g. every 30 min), LogonType 3 or 5, identical `ProcessName` |
| Account lockout storm from a single stale session | High volume but a *single* account and a *single* source, `0xC0000234` appearing after the 10th attempt |

### Tuning guidance

```spl
| search NOT (accounts_targeted=1 AND failed_attempts<=6 AND nonexistent_account_fails=0
              AND src IN ("<known_user_workstation>"))
```

Never suppress on `TargetUserName` alone — that is precisely the account an attacker targets
once they learn it is unmonitored.

---

## D-004 — T1053.005: Scheduled Task Creation for Persistence

| | |
|---|---|
| **ATT&CK Technique** | [T1053.005 — Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| **Tactic** | Persistence (TA0003), Privilege Escalation (TA0004), Execution (TA0002) |
| **Severity** | HIGH → CRITICAL when running as SYSTEM |
| **Data source** | Windows Security Event Log — Event ID 4698 |
| **Detection confidence** | High |
| **Validated in lab** | Yes — 2026-06-27 |
| **Triage playbook** | [`07-alert-triage-playbooks/T1053.005-scheduled-task.md`](../07-alert-triage-playbooks/T1053.005-scheduled-task.md) |

### Hunting query — every task created, with the XML unpacked

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4698
| rex field=TaskContent "<Command>(?<task_command>[^<]+)</Command>"
| rex field=TaskContent "<Arguments>(?<task_arguments>[^<]+)</Arguments>"
| rex field=TaskContent "<UserId>(?<run_as_sid>[^<]+)</UserId>"
| rex field=TaskContent "<LogonType>(?<task_logon_type>[^<]+)</LogonType>"
| eval runs_as = case(
    run_as_sid=="S-1-5-18", "SYSTEM",
    run_as_sid=="S-1-5-19", "LOCAL SERVICE",
    run_as_sid=="S-1-5-20", "NETWORK SERVICE",
    true(), run_as_sid)
| table _time, ComputerName, SubjectUserName, TaskName, task_command, task_arguments, runs_as
| sort - _time
```

### Alerting query — risk-scored task creation

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4698
| eval tc = lower(TaskContent), tn = lower(TaskName)
| rex field=TaskContent "<Command>(?<task_command>[^<]+)</Command>"
| rex field=TaskContent "<Arguments>(?<task_arguments>[^<]+)</Arguments>"
| eval risk = 0
    + if(like(tc,"%powershell%") OR like(tc,"%cmd.exe%") OR like(tc,"%wscript%")
      OR like(tc,"%cscript%") OR like(tc,"%mshta%") OR like(tc,"%rundll32%"), 3, 0)
    + if(like(tc,"%-enc%") OR like(tc,"%hidden%") OR like(tc,"%bypass%")
      OR like(tc,"%-nop%"), 3, 0)
    + if(like(tc,"%\\users\\public\\%") OR like(tc,"%\\appdata\\%")
      OR like(tc,"%\\temp\\%") OR like(tc,"%\\programdata\\%"), 2, 0)
    + if(like(tc,"%s-1-5-18%"), 2, 0)
    + if(like(tc,"%<logontrigger>%") OR like(tc,"%<boottrigger>%"), 1, 0)
| eval name_masquerade = if(
    (like(tn,"%update%") OR like(tn,"%defender%") OR like(tn,"%windows%")
     OR like(tn,"%microsoft%") OR like(tn,"%edge%") OR like(tn,"%onedrive%")
     OR like(tn,"%health%"))
    AND NOT like(tn,"\\microsoft\\windows\\%"), "YES", "NO")
| eval risk = risk + if(name_masquerade=="YES", 3, 0)
| where risk >= 4
| eval severity = case(risk >= 9, "CRITICAL", risk >= 6, "HIGH", true(), "MEDIUM")
| eval mitre_technique = "T1053.005", mitre_tactic = "Persistence"
| table _time, ComputerName, SubjectUserName, TaskName, task_command, task_arguments,
        name_masquerade, risk, severity
| sort - risk, - _time
```

### Detection logic

Scheduled tasks are the most common Windows persistence mechanism precisely because
creating one is a normal administrative act. The rule therefore scores four independent
attacker tells:

1. **Interpreter as the task action (3).** Legitimate software schedules *its own binary*
   (`OneDriveStandaloneUpdater.exe`). Malware schedules an *interpreter* (`powershell.exe`,
   `mshta.exe`) because it has no signed binary of its own to run.
2. **Evasion arguments (3).** Same rationale as D-001, applied to the task's `<Arguments>`.
3. **Non-standard execution path (2).** Vendors install to `Program Files`. `AppData`,
   `Temp`, `Public` and `ProgramData` are writable by a low-privileged user — the reason
   attackers stage there.
4. **Name masquerading (3).** A task called `WindowsUpdateHelper` sitting in the task root
   (`\`) rather than under `\Microsoft\Windows\` is impersonating a system component. Real
   Microsoft tasks live in the `\Microsoft\Windows\<component>\` namespace; the folder path is
   the tell, and it is not something the attacker can fake without administrative access to
   that protected namespace.

**Lab observation:** the emulated task
`schtasks /create /tn "WindowsUpdateHelper" /tr "powershell.exe -nop -w hidden -c ..." /sc onlogon /ru System /f`
scores **3 (powershell) + 3 (`-nop`/`hidden`) + 2 (SYSTEM SID) + 1 (logon trigger) + 3
(name masquerade) = 12 → CRITICAL**. Every one of the four tells is present, which is what
makes this a textbook-quality detection sample rather than an edge case.

Note also the paired 4688 event: `schtasks.exe` creating the task is itself logged, giving a
second, independent observation of the same act — useful when 4698 auditing is misconfigured.

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4688 CommandLine="*schtasks*"
    (CommandLine="*/create*" OR CommandLine="*-create*")
| table _time, ComputerName, SubjectUserName, ParentProcessName, CommandLine
```

### Known false positives

| Legitimate source | Pattern |
|---|---|
| Software installers (Chrome, Adobe, Zoom, Java) | Create updater tasks at install time; task action is the vendor's own signed `.exe` in `Program Files`; parent is `msiexec.exe` |
| Backup / AV agents | Tasks running as SYSTEM on a schedule — trips the SYSTEM clause; whitelist by vendor path |
| Admin-authored maintenance scripts | Genuinely use `powershell.exe -NoProfile`; verify against a change ticket |
| MDM/RMM tooling | Creates tasks remotely, often from `ProgramData` — trips two clauses at once |

### Tuning guidance

Suppress by **vendor path + task folder**, never by task name (the name is exactly what an
attacker controls):

```spl
| search NOT (task_command="C:\\Program Files*" AND like(tn,"\\microsoft\\windows\\%"))
| search NOT (SubjectUserName="SYSTEM" AND task_command="*\\Google\\Update\\GoogleUpdate.exe")
```

---

## D-005 — T1136.001 / T1078: Local Account Creation and Privileged Group Addition

| | |
|---|---|
| **ATT&CK Technique** | [T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/), [T1078.003 — Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/), [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| **Tactic** | Persistence (TA0003), Privilege Escalation (TA0004) |
| **Severity** | CRITICAL |
| **Data source** | Windows Security Event Log — Event IDs 4720, 4722, 4724, 4732, 4738 |
| **Detection confidence** | Very high (low base rate on a workstation) |
| **Validated in lab** | 4720 confirmed; 4732 requires *Security Group Management* auditing (see prerequisites) |
| **Triage playbook** | [`07-alert-triage-playbooks/T1078-valid-accounts.md`](../07-alert-triage-playbooks/T1078-valid-accounts.md) |

> **Mapping note.** The README lists this simulation as T1078 (Valid Accounts). Strictly,
> the *act of creating* the account is **T1136.001**; T1078 covers the subsequent *use* of
> those credentials, and the `net localgroup administrators` step is **T1098 / T1078.003**.
> Both IDs are carried through the report so the mapping survives review by someone who
> knows the framework.

### Hunting query — full account-lifecycle audit trail

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode IN (4720,4722,4724,4726,4728,4732,4738)
| eval action = case(
    EventCode==4720, "Account CREATED",
    EventCode==4722, "Account ENABLED",
    EventCode==4724, "Password RESET by another user",
    EventCode==4726, "Account DELETED",
    EventCode==4728, "Added to global security group",
    EventCode==4732, "Added to LOCAL security group",
    EventCode==4738, "Account CHANGED",
    true(), EventCode)
| eval affected = coalesce(TargetUserName, MemberName)
| table _time, ComputerName, EventCode, action, SubjectUserName, affected, TargetUserName, MemberSid
| sort _time
```

### Alerting query — creation followed by privileged group addition

The high-fidelity signal is not the creation on its own — it is **create → elevate inside a
short window**, which is the attacker's persistence-plus-privilege play compressed into one
sequence.

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode IN (4720,4732)
| eval account_sid = coalesce(TargetSid, MemberSid)
| stats min(_time) as first_event, max(_time) as last_event,
        values(eval(if(EventCode==4720, TargetUserName, null()))) as created_account,
        values(eval(if(EventCode==4732, TargetUserName, null()))) as group_joined,
        values(SubjectUserName) as performed_by,
        values(ComputerName) as host,
        dc(EventCode) as distinct_events
        by account_sid
| where distinct_events == 2
| eval seconds_between = round(last_event - first_event, 0)
| where seconds_between <= 600
| eval severity = "CRITICAL"
| eval mitre_technique = "T1136.001 → T1098 / T1078.003"
| eval note = "New local account added to a privileged group within " . seconds_between . "s of creation"
| table first_event, host, created_account, group_joined, performed_by, seconds_between, severity, mitre_technique, note
```

### Detection logic

**Why join on SID and not on username.** Event 4732 ("member added to a security-enabled
local group") is deceptive: its `TargetUserName` field holds the **group** name
(`Administrators`), while the member being added appears as `MemberSid` — and `MemberName` is
frequently `-`. Correlating 4720 and 4732 on username therefore silently fails. Joining
`TargetSid` (from 4720) to `MemberSid` (from 4732) is the correct key, and it has the extra
benefit of surviving a rename: an attacker who creates `attacker`, adds it to Administrators,
then renames it to `svc_backup` keeps the same SID throughout.

**Why the base rate makes this CRITICAL.** On a domain workstation, local account creation
should be approximately a never-event — accounts come from the domain. On this standalone
lab host the same holds: any 4720 outside a documented build is anomalous by construction.
Unlike D-001 through D-004, this detection needs no scoring model, because the event itself
is the anomaly.

**Lab observation:** `net user attacker P@ssw0rd123 /add` generated 4720 at 2026-06-27, and
`net localgroup administrators attacker /add` is the paired 4732. Both were executed from an
already-elevated context, which is the honest framing of this emulation: it demonstrates the
*detection* of privilege escalation, not a privilege-escalation *exploit*.

### Companion query — accounts created outside a change window

```spl
index=win_logs sourcetype="WinEventLog:Security" EventCode=4720
| eval hour = strftime(_time, "%H"), weekday = strftime(_time, "%A")
| eval off_hours = if(hour < 7 OR hour > 19 OR weekday IN ("Saturday","Sunday"), "YES", "NO")
| eval severity = if(off_hours=="YES", "CRITICAL", "HIGH")
| table _time, ComputerName, SubjectUserName, TargetUserName, SamAccountName, off_hours, severity
| sort - _time
```

### Known false positives

| Legitimate source | Distinguishing trait |
|---|---|
| IT onboarding a new local user | Matching change ticket; created during business hours by a known admin account; **not** immediately added to Administrators |
| Application install creating a service account | `TargetUserName` matches the vendor's documented account name; `SubjectUserName` = SYSTEM; parent activity shows `msiexec.exe` |
| Break-glass / local admin account provisioning | Documented in the build standard; single event, no 4732 within the window |
| Lab rebuild or imaging | Cluster of 4720s from SYSTEM at first boot |

### Tuning guidance

The correct posture for 4720 on a workstation is **do not tune — verify every one**. If the
volume is genuinely unmanageable, suppress only on the exact tuple of known-good actor plus
known-good account-name pattern, and keep the off-hours query unsuppressed:

```spl
| search NOT (performed_by="SYSTEM" AND created_account IN ("WDAGUtilityAccount","DefaultAccount"))
```

---

## 6. Cross-technique correlation — kill-chain compression

This query is the one that turns five independent alerts into **one incident**. It counts how
many distinct ATT&CK techniques fired on the same host inside a rolling window; multiple
tactics on one host in one hour is the definition of an active intrusion rather than a
coincidence of dual-use events.

```spl
index=win_logs sourcetype="WinEventLog:Security"
    EventCode IN (4624,4625,4688,4698,4720,4732)
| eval cl = lower(CommandLine)
| eval technique = case(
    EventCode==4625,                                              "T1110 Brute Force",
    EventCode==4698,                                              "T1053.005 Scheduled Task",
    EventCode==4720,                                              "T1136.001 Create Account",
    EventCode==4732,                                              "T1098 Group Manipulation",
    EventCode==4688 AND (like(cl,"%-w hidden%") OR like(cl,"%-enc%")
                          OR like(cl,"%-nop%")),                  "T1059.001 PowerShell",
    EventCode==4688 AND (like(cl,"%net view%") OR like(cl,"%arp -a%")
                          OR like(cl,"%ipconfig%")),              "T1018 Discovery",
    true(), null())
| where isnotnull(technique)
| eval killchain_phase = case(
    technique=="T1018 Discovery",          "2. Reconnaissance (internal)",
    technique=="T1110 Brute Force",        "4. Exploitation",
    technique=="T1059.001 PowerShell",     "4. Exploitation",
    technique=="T1053.005 Scheduled Task", "5. Installation",
    technique=="T1136.001 Create Account", "5. Installation",
    technique=="T1098 Group Manipulation", "7. Actions on Objectives",
    true(), "Unclassified")
| bin _time span=1h
| stats dc(technique) as techniques_observed,
        values(technique) as techniques,
        values(killchain_phase) as killchain_phases,
        count as total_events,
        values(SubjectUserName) as users
        by _time, ComputerName
| where techniques_observed >= 2
| eval severity = case(techniques_observed >= 4, "CRITICAL",
                       techniques_observed == 3, "HIGH",
                       true(), "MEDIUM")
| eval incident_note = "Multi-technique activity — correlate as single incident"
| sort - techniques_observed, - _time
```

---

## 7. Detection coverage summary

| ID | Technique | Tactic | Event ID | Severity | Detection type | Validated |
|---|---|---|---|---|---|---|
| D-001 | T1059.001 PowerShell | Execution | 4688 | HIGH | Behavioural (weighted scoring) | ✅ |
| D-002 | T1018 / T1016 Discovery | Discovery | 4688 | MEDIUM | Behavioural (burst / session density) | ✅ |
| D-003 | T1110 Brute Force | Credential Access | 4625 | HIGH | Statistical (threshold + velocity) | ✅ |
| D-004 | T1053.005 Scheduled Task | Persistence | 4698 | HIGH/CRITICAL | Behavioural (risk scoring) | ✅ |
| D-005 | T1136.001 / T1078.003 / T1098 | Persistence, PrivEsc | 4720, 4732 | CRITICAL | Anomaly (base rate) + correlation | ✅ / ⚠️ 4732 |
| D-C01 | Multi-technique correlation | — | multiple | CRITICAL | Correlation | ✅ |

### Known coverage gaps in this lab

| Gap | Impact | Compensating control / roadmap |
|---|---|---|
| No Sysmon (ARM64/QEMU) | No hashes, no `OriginalFileName`, no network-connection-to-process linkage, no DLL loads | 4688 + command-line auditing; Wireshark for the network layer. See [`setup/README.md`](../setup/README.md) |
| No PowerShell Script Block Logging (4104) | Encoded payloads are detected but not *decoded* | Highest-priority next addition; documented in the roadmap |
| No Linux telemetry | Cross-platform lateral movement invisible | Planned — [`06-linux-target/`](../06-linux-target/) |
| No Splunk Universal Forwarder on Kali (no Linux ARM64 build) | Attacker-side telemetry is manual (pcap) | Wireshark captures collected out-of-band |
| Single host | No lateral-movement correlation across endpoints | Accepted limitation of a 8 GB single-laptop lab |

---

## 8. Operationalising these queries as alerts

Suggested saved-search configuration if these are deployed as scheduled alerts. Throttling
matters as much as the query — an untuned brute-force alert will generate one ticket per
event and bury the analyst.

| Detection | Cron | Time range | Throttle (suppress) |
|---|---|---|---|
| D-001 PowerShell | `*/10 * * * *` | last 15 min | 1 h, by `ComputerName, SubjectUserName` |
| D-002 Discovery burst | `*/15 * * * *` | last 30 min | 2 h, by `ComputerName, SubjectLogonId` |
| D-003 Brute force | `*/5 * * * *` | last 10 min | 30 min, by `ComputerName, src` |
| D-003b Failure→success | `*/5 * * * *` | last 20 min | none — every hit is escalated |
| D-004 Scheduled task | `*/10 * * * *` | last 15 min | 1 h, by `ComputerName, TaskName` |
| D-005 Account creation | `*/5 * * * *` | last 10 min | none — every hit is verified |
| D-C01 Correlation | `0 * * * *` | last 2 h | 4 h, by `ComputerName` |

---

## References

- MITRE ATT&CK Enterprise Matrix — https://attack.mitre.org/matrices/enterprise/
- Microsoft, *Windows Security Auditing Events* — Events 4624, 4625, 4688, 4698, 4720, 4732
- Microsoft, *Command line process auditing* — `Include command line in process creation events`
- NIST SP 800-61 Rev. 2 — *Computer Security Incident Handling Guide* (severity/SLA model)
- Splunk, *Search Reference* — `eval`, `stats`, `bin`, `rex`, `like()`
