# Incident Report - INC0050001 (P1)

**Title:** CPM cannot rotate root@UNXPRD02 - automatic management disabled
**Raised:** 2026-11-27 02:13  **Resolved:** 2026-11-27 02:55  **Duration:** 42 min  **SLA (1h):** Met
**On-call engineer:** Jamie Rowe (jrowe)

## What happened
The nightly CPM cycle tried to rotate the root password on UNXPRD02 because it reached its 30-day maximum age. All three attempts failed with "address unreachable", so CPM suspended automatic management of the account and raised a P1.

## Root cause
UNXPRD02 was offline for approved kernel patching under CHG0040002 (22:00-03:00). The CPM schedule did not take the change window into account.

## Impact
None to users. The existing root password stayed valid and vaulted. The account was out of rotation policy for about 30 minutes.

## Timeline
- 02:20 Acknowledged page. Reviewed CPM log: 3 failed change attempts, 'address unreachable'.
- 02:25 Connectivity test to UNXPRD02 failed. Found CHG0040002 (kernel patching, window 22:00-03:00) - host still rebooting.
- 02:28 Contacted Unix on-call; confirmed reboot in progress. Credential is NOT compromised - root password unchanged and still vaulted.
- 02:40 UNXPRD02 back online. Verified SSH port reachable.
- 02:42 Resumed CPM, forced change: True. Verify: True.
- 02:55 Resolved. Recommendation: CPM should skip hosts inside an approved change window.

## Resolution
Host was offline for approved patching (CHG0040002). CPM resumed, password rotated and verified.

## Follow-up actions
- Suppress CPM changes for hosts inside an approved change window, and retry after the window closes.
- Add UNXPRD02 to the post-patching verification checklist.
