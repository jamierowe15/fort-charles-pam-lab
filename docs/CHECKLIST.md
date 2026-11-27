# Fort Charles PAM Lab - Requirements Checklist

Run: 2026-11-26 19:50  |  PowerShell 5.1.26100.9818  |  Checks passed: 56 / 56

Posting: TD Information Security Analyst II - Privileged Access Management (R_1521713)

| ID | Posting requirement | Checks | Status |
|---|---|---|---|
| RESP-1 | Add, remove, change and manage credentials in CyberArk across a variety of systems | 2 | COVERED |
| RESP-2 | Enterprise-wide vaulting and management of credentials (CyberArk PAS suite) | 1 | COVERED |
| RESP-3 | Manage requests from users, managers and teams in priority and in a timely manner | 2 | COVERED |
| RESP-4 | Analytical research, analysis, compliance and risk management (IAM SME) | 2 | COVERED |
| RESP-5 | Ensure the bank's IAM policies and guidelines are adhered to and implemented | 5 | COVERED |
| RESP-6 | Off-peak work and rotational on-call support | 1 | COVERED |
| RESP-7 | Ensure the ongoing quality and adherence of all IAM controls | 2 | COVERED |
| REQ-1 | CyberArk: Credential Management | 2 | COVERED |
| REQ-2 | CyberArk: Enterprise Password Vault (EPV) | 5 | COVERED |
| REQ-3 | CyberArk: Central Password Manager (CPM) | 2 | COVERED |
| REQ-4 | CyberArk: Password Vault Web Access (PVWA) workflows | 3 | COVERED |
| REQ-5 | CyberArk: Privileged Session Manager (PSM) | 4 | COVERED |
| REQ-6 | CyberArk: Application Identity Manager (AIM / Credential Provider) | 3 | COVERED |
| REQ-7 | CyberArk utilities (bulk upload, discovery, vault data export) | 4 | COVERED |
| REQ-8 | PowerShell scripting experience | 2 | COVERED |
| REQ-9 | Platforms: Active Directory, Mainframe, Unix, Windows, Database | 4 | COVERED |
| REQ-10 | Working knowledge of SailPoint-style access governance (certification, SoD) | 2 | COVERED |
| REQ-11 | IAM technologies and standards; IT access management lifecycle | 4 | COVERED |
| REQ-12 | Security and technology standards incl. request systems | 2 | COVERED |
| REQ-13 | Written communication (reports, incident write-up) | 2 | COVERED |
| REQ-14 | Research, analyze and problem-solve issues | 2 | COVERED |

## Every check

| Req | Test | Result | Evidence |
|---|---|---|---|
| REQ-2 | Vault encrypts every secret with AES-256 and decrypts it back exactly | PASS | Protect/Unprotect round trip |
| REQ-2 | Vault detects tampering with an encrypted object (HMAC integrity) | PASS | Flipped one byte of ciphertext |
| REQ-2 | Vault master key is protected at rest | PASS | Windows DPAPI (CurrentUser scope) |
| REQ-11 | Safe access is granted from the role model (RBAC), not ad hoc | PASS | 29 memberships |
| RESP-1 | Bulk onboarding added 11 privileged accounts across 8 platform types | PASS | 11 onboarded |
| REQ-7 | Upload utility rejected bad rows with clear reasons (missing platform, duplicate, unknown safe) | PASS | 3 rejected |
| RESP-5 | Weak onboarded password was flagged for immediate CPM change | PASS | 1 flagged |
| REQ-2 | Plaintext upload file was securely destroyed after import | PASS | accounts-feed.csv removed |
| REQ-7 | Discovery found every unmanaged privileged account on the estate (2 of 2) | PASS | 2 pending |
| REQ-8 | PowerShell discovery against this real computer ran read-only (or skipped safely) | PASS | found 9 local accounts, 2 in Administrators |
| REQ-3 | CPM changed every password past its platform max age (AD, RACF, SSH key) | PASS | adm_tier0 age 45 -> 0 days |
| REQ-3 | CPM detected the out-of-band sa change and reconciled it | PASS | Verify mismatch -> reconcile -> verify OK |
| RESP-5 | Every vaulted secret now meets its platform password policy | PASS | Policy test on all accounts |
| REQ-9 | Mainframe RACF passwords follow z/OS rules (8 chars, A-Z 0-9 @#$, letter first) | PASS | OPSAUTO rotated |
| REQ-9 | Unix SSH key rotated to a new RSA-2048 key and pushed to the host | PASS | SHA256:f75a3fc00efe8cc777152f5169ec7750 |
| RESP-5 | Least privilege: auditors and PAM admins can manage/see safes but cannot view passwords | PASS | Both denied RetrieveAccounts |
| REQ-12 | Requests are validated against ITSM: bad format and closed tickets rejected, open change accepted | PASS | ServiceNow number + state check |
| REQ-4 | Dual control: no access before approval, self-approval blocked, manager approval works | PASS | Pending -> SoD block -> Approved |
| REQ-4 | Exclusive check-out blocks a second user while the account is in use | PASS | Account is exclusively checked out by amorgan |
| REQ-1 | One-time password: credential rotated on check-in so the used password is dead | PASS | Old password rejected by target |
| RESP-5 | Approved access is time-boxed and expires automatically | PASS | Request approval window has expired |
| REQ-4 | Non-prod safe: no dual control, but a business reason is still mandatory | PASS | Reason enforced |
| REQ-5 | PSM isolates the credential: no password appears in any session or recording | PASS | 4 recordings scanned |
| REQ-5 | PSM blocks destructive commands and terminates the session | PASS | rm -rf / blocked |
| REQ-5 | PSM raises alerts for risky commands on Unix, Mainframe and SQL Server | PASS | cat /etc/shadow, ALTUSER SPECIAL, xp_cmdshell |
| REQ-5 | PSM refuses connections without safe permission | PASS | No UseAccounts permission on safe PROD-UNIX-Root |
| REQ-9 | RACF ID rotated after its PSM session ended (one-time policy) | PASS | SYSPROG1 changed |
| REQ-6 | Credential Provider releases the password only to the right machine, OS user and binary | PASS | 1 granted, 3 denied |
| RESP-5 | Application credentials are not available to humans | PASS | No RetrieveAccounts permission on safe APP-Payments-CCP |
| REQ-6 | Hardcoded credential found, removed from config and the exposed password rotated | PASS | 1 -> 0 findings |
| REQ-6 | Rotation is transparent to the application (it always gets the current password) | PASS | Re-fetch after CPM change |
| RESP-6 | Overnight on-call: P1 CPM incident resolved inside the 1-hour SLA and overtime logged | PASS | 02:13 -> 02:55 |
| REQ-14 | Root cause found (change window), fix applied and a prevention step recommended | PASS | See incident report |
| REQ-13 | Written incident report produced for the P1 | PASS | Reports\incident-INC0050001.md |
| REQ-11 | Joiner received exactly the access their role defines | PASS | nwilliams -> PROD-DB-DBA |
| REQ-11 | Mover lost old-role access and gained new-role access (no privilege creep) | PASS | ojames WIN -> UNIX |
| REQ-11 | Leaver fully revoked, blocked from login, and every password they saw was rotated | PASS | 1 rotated |
| RESP-3 | Requests worked strictly in priority order (P2 before P3 before P4) | PASS | P2,P2,P3,P4,P4,P4 |
| RESP-3 | Every request resolved within its SLA | PASS | 6 tickets |
| REQ-14 | Revoked RACF ID unlocked and reconciled so the sysprog can work again | PASS | INC0050002 |
| RESP-1 | Accounts added, removed and changed on request (onboard, delete, immediate change) | PASS | RITM0050003/05/07 |
| REQ-7 | Discovered accounts were all onboarded or removed (pending queue empty) | PASS | oracle_bkp onboarded, test_admin removed |
| REQ-10 | Certification revoked dormant, excess and SoD-conflicting access | PASS | gthompson, dbrown, mlewis |
| REQ-10 | Ticket-justified exception kept; role-based access approved | PASS | sgrant RITM0050006 kept |
| RESP-4 | All 7 seeded risk scenarios were detected by analytics rules | PASS | R1 R2 R3 R4 R5 R6 R7 |
| RESP-4 | Late-night retrieval by the soon-to-leave admin was flagged | PASS | rhenry 23:40 |
| RESP-7 | Audit trail is intact and detects both edited and deleted entries | PASS | 196 entries |
| RESP-7 | All 11 IAM controls pass | PASS | 0 failing |
| REQ-2 | No plaintext secrets anywhere on disk (vault, recordings, reports, configs) | PASS |  |
| RESP-2 | Every privileged account across the estate is vaulted and CPM-managed | PASS | C01-C04 |
| REQ-13 | Executive summary written for management in plain language | PASS | Reports\executive-summary.txt |
| REQ-7 | Vault data export produced (accounts, safe members, CPM activity) with no secrets | PASS | ExportVaultData-style CSVs |
| REQ-9 | Credentials managed on Active Directory, Windows, Unix, Mainframe and Database | PASS | Active Directory, Windows, Unix, Mainframe, Database |
| REQ-1 | Full credential lifecycle shown: onboard, rotate, retrieve, reconcile, unlock, delete | PASS | Audit events |
| REQ-8 | Lab is written entirely in PowerShell (functions, crypto, CSV/JSON, reporting) | PASS | 62 functions, PowerShell 5.1.26100.9818 |
| REQ-12 | Every privileged action is tied to a ServiceNow ticket or approved request | PASS | 7 requests checked |

## Not covered by this lab (honest gaps)

- Hands-on work with the real CyberArk / Idira product (this lab models its concepts)
- CyberArk Trustee / Defender certifications (Trustee retired Nov 10, 2026 - Idira PAM training instead)
- The SailPoint product itself (the lab models its certification and SoD concepts)
- University technology degree
