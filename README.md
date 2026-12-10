<a id="readme-top"></a>

<div align="center">

# 🏰 Fort Charles PAM Lab

**A self-running Privileged Access Management lab in PowerShell, modelled on the CyberArk Privileged Access Security (PAS) suite (now Palo Alto Networks Idira)**

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?logo=powershell&logoColor=white)](#-quick-start)
[![Checks](docs/badges/checks.svg)](docs/CHECKLIST.md)
[![Platforms](docs/badges/platforms.svg)](#-platforms-covered)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

### [▶ View the live lab report](https://jamierowe15.github.io/fort-charles-pam-lab/) · [Requirements checklist](docs/CHECKLIST.md) · [Sample PSM recording](docs/sample-psm-recording.log) · [Incident report](docs/incident-INC0050001.md)

</div>

---

Named after **Fort Charles** in Port Royal, Jamaica, the fort that guarded the harbour. This vault guards the keys to the kingdom.

One script builds a simulated enterprise vault and runs **two working days of PAM operations** from start to finish: onboarding, password rotation, access requests, recorded sessions, application credentials, an overnight on-call incident, the identity lifecycle, access certification, threat analytics and controls testing. It then proves every step with **56 automated checks**, mapped line by line to a real PAM analyst job posting.

> **Safe to run.** Everything is simulated. The script changes nothing on your computer. The only real system call is a **read-only** listing of local Windows accounts (the discovery demo), and no real passwords are ever read.

<!-- polish:demo:start -->
<p align="center"><img src=".github/assets/terminal.svg" alt="Lab run: every check passing" width="85%"></p>
<p align="center"><sub>Real results from <a href="docs/CHECKLIST.md"><code>docs/CHECKLIST.md</code></a></sub></p>
<!-- polish:demo:end -->

## 📑 Contents
- [Quick start](#-quick-start)
- [How it works](#-how-it-works)
- [What the lab does](#-what-the-lab-does)
- [Platforms covered](#-platforms-covered)
- [Mapping to the real product](#-mapping-to-the-real-product)
<!-- - [Job requirements coverage](#-job-requirements-coverage) -->
- [Output](#-output)
- [Scope and honesty](#-scope-and-honesty)

## 🚀 Quick start

```powershell
git clone https://github.com/jamierowe15/fort-charles-pam-lab.git
cd fort-charles-pam-lab
powershell -ExecutionPolicy Bypass -File .\FortCharlesPAMLab.ps1
```

- **Requirements:** Windows 10/11 with Windows PowerShell 5.1 (built in) or PowerShell 7. No admin rights, modules or internet needed.
- **Runtime:** about 3–5 seconds.
- **Result:** `RESULT: ALL 56 CHECKS PASSED`, after which the HTML dashboard opens from `.\FortCharles-Output\`.

## 🧭 How it works

```mermaid
flowchart LR
    A[CSV feed and<br/>account discovery] --> B[(EPV vault<br/>AES-256 safes)]
    B --> C[CPM<br/>verify / change / reconcile]
    B --> D[PVWA<br/>tickets and dual control]
    D --> E[PSM<br/>recorded sessions]
    B --> F[AIM / CCP<br/>app credentials]
    G[HR feed<br/>joiner / mover / leaver] --> B
    B --> H[Hash-chained<br/>audit trail]
    H --> I[PTA rules and<br/>IAM controls]
    I --> J[HTML report and<br/>requirements checklist]
```

## 🛠 What the lab does

| # | Section | Models | What happens |
|---|---|---|---|
| 1 | Vault foundation | **EPV** | AES-256 + HMAC encrypted objects, a DPAPI-protected master key, 6 safes, role-based safe membership using real PAS permission names, and tamper detection |
| 2 | Bulk onboarding | **Password Upload Utility** | 14-row feed: 11 accounts onboarded across 8 platform types, 3 bad rows rejected with reasons, a weak password flagged, and the plaintext file securely wiped |
| 3 | Discovery | **Accounts Discovery** | A real read-only scan of local accounts, plus a network scan that finds 2 unmanaged privileged accounts |
| 4 | CPM cycle | **CPM** | Verify, change and reconcile; expired AD, RACF and SSH-key credentials rotated; an out-of-band `sa` change caught and reconciled |
| 5 | Access workflows | **PVWA** | ServiceNow ticket validation, dual control, blocked self-approval, exclusive check-out, one-time passwords, time-boxed access, least privilege |
| 6 | Sessions | **PSM** | Credential injected but never shown, sessions recorded, risky commands flagged, and `rm -rf /` blocked with the session terminated |
| 7 | App credentials | **AIM / CCP** | App authenticated by machine, OS user and executable hash; a hardcoded password found, removed and rotated with no code change |
| 8–9 | On-call | CPM failure handling | Host offline during a change window → CPM disabled → P1 raised at 02:13 → runbook → resolved at 02:55 inside SLA, with an incident report |
| 10 | Identity lifecycle | IGA / HR feed | Joiner, mover (no privilege creep) and leaver (full revoke plus rotation of every password they saw) |
| 11 | Request queue | ITSM | 6 ServiceNow tickets worked strictly by priority, with every SLA met |
| 12 | Access certification | **SailPoint-style** | Revokes dormant, out-of-model and SoD-conflicting access; keeps ticket-justified exceptions |
| 13 | Threat analytics | **PTA** | 7 detection rules over the audit trail |
| 14 | Audit integrity | Vault audit | A SHA-256 hash-chained log, proven to detect edited and deleted entries |
| 15 | Controls testing | IAM assurance | 11 controls, including a scan of every output file for plaintext secrets |
| 16 | Reporting | **ExportVaultData** style | CSV exports, an executive summary and an HTML dashboard |

## 🖥 Platforms covered

| Platform | Example account | Policy highlights | PSM connector |
|---|---|---|---|
| Active Directory | `adm_tier0` | 20 chars, 30-day rotation, exclusive, one-time | PSM-RDP |
| Windows local | `Administrator` | 16 chars, 60-day rotation | PSM-RDP |
| Unix (password) | `root` | 20 chars, 30 days, exclusive, command policy | PSM-SSH |
| Unix (SSH key) | `svc_ansible` | RSA-2048, 90-day rotation | PSM-SSH |
| Mainframe z/OS | `SYSPROG1` | RACF rules: 8 chars, letter first, `@#$` allowed | PSM-TN3270 |
| SQL Server | `sa` | 24 chars, `xp_cmdshell` flagged | PSM-SSMS |
| Oracle | `SYSTEM` | 24 chars, letter first, `_#$` only | PSM-SQLPlus |
| Application | `svc_paybatch_db` | 32 chars, retrieved by AppID only | none (CCP) |

## 🔁 Mapping to the real product

| In this lab | In CyberArk PAS / Idira |
|---|---|
| `Add-VaultAccount`, CSV feed | PVWA *Add Account*, Password Upload Utility, `Add-PASAccount` (psPAS) |
| `Invoke-CpmVerify / Change / Reconcile` | CPM operations, `Invoke-PASCPMOperation` |
| Platform definitions | Platform management (policy, connector, exclusive/one-time) |
| `Add-SafeMember` + permission templates | Safe members and authorizations, `Add-PASSafeMember` |
| `New-AccessRequest` / `Approve-AccessRequest` | Dual control and ticketing integration |
| `Get-VaultCredential` / `Invoke-CheckIn` | Show/Copy password, exclusive accounts, check-in |
| `Start-PsmSession` | PSM connection, recording, command policy |
| `Get-CcpPassword` | Central Credential Provider with AppID authentication |
| Threat analytics rules | PTA risk events |

<!-- HIDDEN FOR NOW
## ✅ Job requirements coverage

Built against a real *Privileged Access Management analyst* job description. All 21 requirement lines are covered by at least one automated check. See the [full checklist](docs/CHECKLIST.md).

-->
## 📂 Output

| Path | Contents |
|---|---|
| `FortCharles-Output/FortCharles-Report.html` | Dashboard ([live copy](https://jamierowe15.github.io/fort-charles-pam-lab/)) |
| `FortCharles-Output/CHECKLIST.md` | Every requirement and check, with evidence |
| `FortCharles-Output/Vault/` | Encrypted safes, protected master key, hash-chained `audit.jsonl` |
| `FortCharles-Output/PSM-Recordings/` | Session recordings with policy verdicts |
| `FortCharles-Output/Reports/` | Vault export, CPM activity, tickets, certification, alerts, controls, incident report, executive summary |

`FortCharles-Output/` is git-ignored because it contains the vault master key.

## ⚖ Scope and honesty

This lab **models** CyberArk PAS concepts so they can be demonstrated and explained. It does not claim production experience with the CyberArk/Idira product, CyberArk certifications, or the SailPoint product. All systems, users and credentials are fictional.

---

<div align="center">

**Jamie Rowe** · [github.com/jamierowe15](https://github.com/jamierowe15) · Toronto, ON

*Not affiliated with CyberArk or Palo Alto Networks.*

</div>

<!-- polish:roadmap -->
## 🗺️ Roadmap

- [ ] More attack-path scenarios and detections
- [ ] One-click evidence export for audits
- [ ] Alert forwarding to a SIEM

## 📄 License

[MIT](LICENSE) © 2026 Jamie Rowe

<!-- polish:footer:start -->
---

<p align="center">Built by <a href="https://github.com/jamierowe15">Jamie Rowe</a> · <a href="https://github.com/jamierowe15?tab=repositories">More projects</a> · <a href="#readme-top">Back to top ↑</a></p>
<!-- polish:footer:end -->
