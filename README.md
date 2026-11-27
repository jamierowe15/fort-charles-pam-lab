# Fort Charles PAM Lab

A self-running **Privileged Access Management** lab written in PowerShell and modelled on the **CyberArk Privileged Access Security (PAS)** suite, now Palo Alto Networks Idira.

It's named after Fort Charles in Port Royal, Jamaica, the fort that guarded the harbour. This vault guards the keys to the kingdom.

One script builds a simulated enterprise vault and runs two working days of PAM operations from start to finish: onboarding, rotation, access requests, recorded sessions, application credentials, an overnight on-call incident, identity lifecycle, access certification, threat analytics and controls testing. It finishes with a pass/fail checklist mapped to every requirement in a real PAM analyst job posting.

> Everything is simulated. The script changes nothing on your computer. The only real system call is a **read-only** listing of local Windows accounts (the discovery demo), and no real passwords are ever read.

---

## Run it

```powershell
# 1. Download FortCharlesPAMLab.ps1, then in PowerShell from that folder:
Unblock-File .\FortCharlesPAMLab.ps1
powershell -ExecutionPolicy Bypass -File .\FortCharlesPAMLab.ps1
```

* Built for **Windows PowerShell 5.1** (included with Windows 10/11). It also runs on PowerShell 7 on Windows.
* No admin rights, modules or internet needed. A run takes about 10-20 seconds.
* All output goes to `.\FortCharles-Output\`, which is recreated on every run:

| Output | What it is |
|---|---|
| `FortCharles-Report.html` | Dashboard: requirement coverage, controls, accounts, alerts, sessions, tickets |
| `CHECKLIST.md` | Every posting requirement, every check, pass/fail with evidence |
| `Vault\` | Encrypted safes (`*.cred.json`), DPAPI-protected master key, hash-chained `audit.jsonl` |
| `PSM-Recordings\` | Session recordings with each command and the policy verdict |
| `Reports\` | Vault data export, safe members, CPM activity, tickets, certification, alerts, controls, incident report, executive summary |

The exit code is `0` when every check passes and `1` otherwise.

---

## What the lab does

| # | Section | CyberArk component it models | What happens |
|---|---|---|---|
| 1 | Vault foundation | **EPV** | AES-256 + HMAC object encryption, a master key protected with Windows DPAPI, 6 safes, role-based (RBAC) safe membership with real PAS permission names, and tamper detection on vault objects |
| 2 | Bulk onboarding | **Password Upload Utility** | 14-row CSV feed: 11 accounts onboarded across 8 platform types, 3 bad rows rejected with reasons, a weak password flagged for immediate change, and the plaintext feed securely wiped |
| 3 | Discovery | **Accounts Discovery** | A real read-only scan of local accounts on your PC, plus a simulated network scan that finds 2 unmanaged privileged accounts |
| 4 | CPM cycle | **CPM** | Verify, change and reconcile. Rotates expired AD, RACF and SSH-key credentials, and catches and reconciles an out-of-band `sa` password change |
| 5 | Access workflows | **PVWA** | ServiceNow ticket validation, dual control, blocked self-approval, exclusive check-out, one-time passwords, time-boxed access, mandatory business reason, and least privilege (admins and auditors can't view passwords) |
| 6 | Sessions | **PSM** (RDP/SSH/TN3270/SSMS connectors) | Credentials injected but never shown to the user, sessions recorded, risky commands flagged (`/etc/shadow`, `ALTUSER ... SPECIAL`, `xp_cmdshell`), and `rm -rf /` blocked with the session terminated |
| 7 | App credentials | **AIM / Credential Provider** | Application authenticated by machine, OS user and executable hash. Finds a hardcoded password in a config, removes it, rotates it, and shows the app picks up the new password with no code change |
| 8-9 | On-call | CPM failure handling | Host offline during a change window, CPM fails 3 times and disables the account, a P1 is raised at 02:13, the runbook is followed, it's resolved at 02:55 inside SLA, overtime is logged and a written incident report is produced |
| 10 | Identity lifecycle | IGA / HR feed | Joiner, mover (no privilege creep) and leaver (full revoke plus rotation of every password they saw) |
| 11 | Request queue | ITSM | 6 ServiceNow tickets worked strictly by priority with SLA tracking: unlock a revoked RACF ID, immediate change, onboard a discovered account, remove an orphan, grant an exception, delete a retired server's account |
| 12 | Access certification | **SailPoint-style** campaign | Manager review that revokes dormant, out-of-model and SoD-conflicting access and keeps ticket-justified exceptions |
| 13 | Threat analytics | **PTA** | 7 rules over the audit trail: out-of-hours retrieval, excessive retrievals, risky commands, unmanaged accounts, disabled-user activity, out-of-band changes and self-approval attempts |
| 14 | Audit integrity | Vault audit | A SHA-256 hash-chained log that is proven to detect both an edited entry and a deleted entry |
| 15 | Controls testing | IAM control assurance | 11 controls, including a scan of every output file for any current or historic plaintext secret |
| 16 | Reporting | **ExportVaultData** style | CSV exports, an executive summary and an HTML dashboard |

**Platforms:** Active Directory, Windows local admin, Unix/Linux (password and SSH key), z/OS RACF (8-char rules, letter first, `@#$` allowed), Microsoft SQL Server, Oracle, and application service accounts. Each platform has its own password policy, maximum age, exclusive/one-time settings, PSM connector and command rules.

---

## Job requirements it maps to

Built against TD's *Information Security Analyst II - Privileged Access Management* posting (R_1521713). `CHECKLIST.md` shows which checks prove each requirement:

* Credential management: add, remove, change and manage across systems
* EPV, CPM, PVWA, PSM, AIM and CyberArk utilities
* PowerShell scripting
* AD, Mainframe, Unix, Windows and Database platforms
* SailPoint-style access governance
* IAM lifecycle, standards and request systems
* Prioritised request handling, on-call, compliance and risk, and controls
* Written communication and problem solving

**What this lab does *not* claim:** production experience with the real CyberArk/Idira product, CyberArk certifications, or hands-on SailPoint. It models their concepts so they can be explained and demonstrated.

---

## Mapping to the real product

| In this lab | In CyberArk PAS / Idira |
|---|---|
| `Add-VaultAccount`, CSV feed | PVWA *Add Account*, Password Upload Utility, `Add-PASAccount` (psPAS) |
| `Invoke-CpmVerify / Change / Reconcile` | CPM verify/change/reconcile, `Invoke-PASCPMOperation` |
| Platforms hashtable | Platform management (password policy, PSM connector, exclusive/one-time settings) |
| `Add-SafeMember` + permission templates | Safe members and authorizations, `Add-PASSafeMember` |
| `New-AccessRequest` / `Approve-AccessRequest` | Dual control and ticketing integration |
| `Get-VaultCredential` / `Invoke-CheckIn` | Show/Copy password, exclusive accounts, check-in |
| `Start-PsmSession` | PSM connection, recording, command policy |
| `Get-CcpPassword` | Central Credential Provider with AppID authentication |
| Threat analytics rules | PTA risk events |

---

*Author: Jamie Rowe. Modelled on CyberArk PAS concepts; not affiliated with CyberArk or Palo Alto Networks. All systems, users and credentials are fictional.*
