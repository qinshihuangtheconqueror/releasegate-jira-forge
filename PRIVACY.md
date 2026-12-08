# Privacy Policy — ReleaseGate SOC2 Change Control for Jira Cloud

**Last updated:** December 8, 2026  
**Publisher:** Huy Le Hoang Studio (Independent Developer, Vietnam)  
**Support Contact:** 13charlottekatakuri@gmail.com  

## 1. Zero External Egress (`Runs on Atlassian`)
ReleaseGate SOC2 Change Control runs 100% on Atlassian Forge (`Runs on Atlassian` eligible). The app declares **zero external egress permissions** (`permissions.external` is absent). No Jira issue content, user profile data, API tokens, or analytics telemetry ever leave Atlassian Cloud infrastructure.

## 2. Data Accessed and Stored
- **Read-only Jira Scopes:** `read:jira-work` and `read:jira-user` are used strictly at workflow transition or query time to evaluate Rollback Plan presence, PR/CI evidence links, Change-Freeze windows, and Separation of Duties (SoD).
- **Atlassian-Hosted Forge Storage (`storage:app`):** ReleaseGate stores change-control policy settings and tamper-evident SHA-256 audit log entries (issue key, transition status, decision, policy hash, timestamp, and opaque Atlassian `accountId` references for actor/approver SoD verification) exclusively inside Atlassian's Forge Key-Value Store (`@forge/kvs`).
- **No External Servers or Analytics:** We do not copy, cache, or transmit names, email addresses, IP addresses, or Jira content to any external system or third-party service.

## 3. Retention & Deletion
All stored policy and audit records stay inside your Jira Cloud site's isolated Forge storage and are removed by Atlassian upon app uninstallation, or upon administrator request.

## 4. Contact
For privacy or security inquiries, email **13charlottekatakuri@gmail.com** or open an issue at https://github.com/qinshihuangtheconqueror/releasegate-jira-forge/issues.
