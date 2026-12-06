# ReleaseGate — Codegeist 2026 Submission Pack

> **Target Event:** Codegeist 2026 (`https://codegeist2026.devpost.com/`)  
> **Deadline:** **December 22, 2026 @ 12:00 PM PT** (`2026-12-23 03:00` ICT / Vietnam time)  
> **Primary Track:** **Apps for Software Teams** ($15,000 / $8,000 / $5,000)  
> **Bonus Tracks:** **Best Agents (Rovo / Assignable Agents)** ($1,500) + **Best Marketplace Published App** ($1,500)  
> **Architecture Posture:** 100% **Runs on Atlassian** eligible — Zero `permissions.external`, Zero `remotes`, Zero external hosting (`$0` COGS), strictly read-only Jira scopes (`read:jira-work`, `read:jira-user`, `storage:app`).

---

## Part 1: Ready-to-Paste Devpost Form

### Project Title
`ReleaseGate — Deterministic SOC2 Change Control & Rovo Compliance Copilot`

### Tagline (Elevator Pitch)
`Block risky Jira releases deterministically, fix blockers with a read-only Rovo Compliance Copilot, and export tamper-evident SHA-256 SOC2 audit trails — 100% Runs on Atlassian.`

### Built With (Tags)
`atlassian-forge`, `jira-cloud`, `rovo-agent`, `forge-ui-kit-2`, `forge-kvs`, `nodejs-22`, `typescript`, `soc2-compliance`, `sha256`

### Category / Tracks
- **Main Track:** `Apps for Software Teams`
- **Bonus Track 1:** `Best Agents (Rovo / Assignable Agents)` (`rovo:agent` + 2 `GET` `action` modules)
- **Bonus Track 2:** `Best Marketplace Published App` (submit listing review before Devpost close or select if published/submitted per rules)

---

### Inspiration
Software teams ship dozens of production changes every week, yet SOC2 Type II change-management compliance inside Jira often collapses into rubber-stamped checkboxes: `"Rollback: TBD"`, self-approved tickets, broken Friday afternoon deploys, and mutable issue histories that auditors reject.

Generic AI summarizers cannot enforce deterministic release controls—and enterprise InfoSec teams increasingly block third-party Marketplace apps that exfiltrate Jira data to external servers or LLM APIs.

We built **ReleaseGate** to prove you can combine **hard, deterministic workflow enforcement** with a **context-aware Rovo Compliance Copilot** while keeping **zero external egress** (`Runs on Atlassian`).

---

### What it does
ReleaseGate embeds end-to-end SOC2 change-control directly into Jira Cloud across four integrated Forge surfaces:

1. **Deterministic Workflow Validator (`jira:workflowValidator` — `release-gate-validator`)**
   Enforces four fail-closed release checks before allowing gated transitions (such as `Ready for Production`, `In Production`, `Released`, `Deploy`, `Done`):
   - **Non-Placeholder Rollback Plan:** Extracts rollback instructions from Atlassian Document Format (ADF) JSON, Markdown/Wiki headings, or `customfield_rollback_plan`, requiring >= 30 meaningful characters and >= 4 distinct terms while rejecting `"TBD"`, `"TODO"`, `"N/A"`, `"None"`, and unfinished filler.
   - **HTTPS PR / CI Evidence Gate:** Requires at least one valid `https://` Pull Request, commit, or CI run URL (in Remote Links, `customfield_evidence_url`, or description) for High/Critical/Blocker/P0/P1 issues and all production transitions—blocking `http://`, `localhost`, private IPs, and `/tbd` placeholders.
   - **IANA Change-Freeze Calendar:** Blocks releases during configured weekly windows (default Friday 16:00 – Monday 08:00 UTC) and holiday blackout ranges, permitting emergency bypass **only** when both the `emergency_override` label and **two independent eligible approvers** are present.
   - **Separation of Duties (SoD):** Blocks assignee and reporter self-approval and **never** auto-promotes the transition actor when an independent approver is missing.

2. **Tamper-Evident SHA-256 Audit Panel (`jira:issuePanel` — `release-gate-audit-panel`)**
   Every `ALLOW`, `BLOCK`, and `SKIP_UNGATED` decision is appended to a hash-chained ledger (`prevHash -> entryHash` over canonical JSON) stored in chunked Forge KVS segments (`<= 40 KB` / 50 entries per segment with 16-shard indexing). Developers and auditors inspect chain integrity inline on every Jira issue and export OWASP formula-injection-sanitized CSV or JSON evidence.

3. **Read-Only Rovo Compliance Copilot (`rovo:agent` — `releasegate-compliance-agent`)**
   Developers ask **ReleaseGate Compliance Copilot** in Rovo Chat:
   - *“Is PAY-142 ready for Production?”* -> Calls `evaluate-release-readiness` (`actionVerb: GET`), evaluates live Jira issue fields + remote links against the active policy using `evaluateChangeControlPolicy(...)`, and outputs a structured readiness verdict (`READY` / `BLOCKED` / `UNGATED`) plus an exact developer remediation checklist—with **zero storage or Jira mutations**.
   - *“Verify the SHA-256 audit chain for tampering”* -> Calls `verify-audit-chain` (`actionVerb: GET`) to cryptographically re-hash and verify chunked KVS segments for a single issue or summarize integrity across all tracked issues (`{ valid, totalEntries, headHash, issueMatches, brokenAtSeq }`).

4. **Privileged Admin Policy & Global SOC2 Export (`jira:adminPage` — `release-gate-admin-page`)**
   Jira administrators configure freeze timezones, blackout windows, rollback minimums, and export global multi-issue SOC2 CSV/JSON bundles behind strict `moduleKey` authorization boundaries that prevent Issue Panel callers from ever reading cross-issue logs or altering policies.

---

### How we built it
- **Platform & Runtime:** Built natively on **Atlassian Forge (`nodejs22.x`)** with UI Kit 2 (`@forge/react`, `@forge/bridge`), `@forge/api`, `@forge/kvs`, and `@forge/resolver`.
- **Clean DI Architecture:** Pure TypeScript core (`policyEngine.ts`, `auditChain.ts`, `canonical.ts`, `forgeHandlers.ts`) separated from runtime Forge bindings (`forgeEntry.ts`), enabling fast deterministic unit testing with `InMemoryForgeStorage` and mocked Jira adapters alongside static esbuild bundling for `forge deploy`.
- **Strict Read-Only Zero-Egress Security:**
  - `manifest.yml` declares **only** `storage:app`, `read:jira-work`, and `read:jira-user`.
  - `permissions.external`, `remotes`, `connectModules`, and `providers` are completely absent—keeping 100% of data and compute inside Atlassian Cloud (`$0` external server COGS).
  - Both Rovo `action` modules explicitly declare `actionVerb: GET`, execute Jira reads via `api.asUser().requestJira(...)` (preventing confused-deputy access across restricted issues), gate global audit summaries on Jira `ADMINISTER` permission, and never write to storage or Jira.
  - Split resolvers enforce `req.context.moduleKey` and issue-context binding (`extension.issue.key`) so Issue Panel views cannot escalate privileges or query neighboring issues.

---

### Challenges we ran into
1. **Real Jira Cloud Validator Payloads vs. Unit Mocks:** Real `jira:workflowValidator` events often send only `{ id, key }` without `issue.fields`, pass `modifiedFields` as an array of `{ fieldId, newValue }`, pass `configuration` as a JSON string, and represent descriptions in Atlassian Document Format (ADF) JSON. We built ADF recursive text/URL extraction, array/object `modifiedFields` normalization, and automatic `api.asApp().requestJira(...)` hydration with fail-closed error handling.
2. **KVS 240 KiB Item Limits & Concurrency:** Storing an unbounded audit array in one KVS key risks hitting Forge's per-item size cap and lost updates under concurrent transitions. We engineered chunked `<= 40 KB` audit segments with cross-segment hash verification, a 16-shard key directory, and per-key async mutexes.
3. **Preventing AI Hallucination in Compliance Decisions:** Compliance verdicts must never be guessed by an LLM. By making `rovo:agent` delegate 100% of checks to deterministic TypeScript `GET` actions (`evaluate-release-readiness` and `verify-audit-chain`), Rovo explains blockers in plain developer language while every pass/fail reason and SHA-256 hash comes straight from verified code.

---

### Judging Criteria Alignment (5 × 20%)

| Criterion (20% each) | How ReleaseGate Scores Maximum Points |
|---|---|
| **1. Technological Implementation (20%)** | Combines 5 Forge modules (`jira:workflowValidator`, `jira:issuePanel`, `jira:adminPage`, `rovo:agent`, `action`) on `nodejs22.x` + UI Kit 2 + chunked SHA-256 `@forge/kvs` ledger + strict `moduleKey` & issue-scoped AuthZ + deterministic automated tests (`vitest` + `tsc --noEmit`). |
| **2. Design (20%)** | Zero-clutter native UI Kit 2 Issue Panel (`Lozenge` chain status, `Badge` hashes, 1-click CSV/JSON export), Admin Policy editor, and conversational **ReleaseGate Compliance Copilot** with clickable `conversationStarters` and numbered remediation steps. |
| **3. Potential Impact (20%)** | Solves a high-urgency pain point for every SaaS/fintech engineering org chasing SOC2/ISO-27001 audits—replacing manual release spreadsheets and InfoSec vendor reviews with a `$0`-egress `Runs on Atlassian` app. |
| **4. Innovation / Idea (20%)** | First-of-its-kind **hybrid deterministic + Rovo agent** compliance architecture: hard fail-closed workflow gates + cryptographic hash-chained KVS proof + read-only Rovo Copilot that translates cryptic policy blocks into exact developer fixes without risking LLM bypasses. |
| **5. Presentation (20%)** | Crisp <4-minute live Jira Cloud walkthrough showing a real blocked transition, Rovo Copilot diagnosis, one-step issue remediation, successful deploy, inline SHA-256 verification, and tamper-evident SOC2 export. |

---

## Part 2: Tight <4-Minute Demo Video Script (Target: 3 min 35 sec)

> **Recording Rules:** Record 1080p clean screen capture of your Jira Cloud sandbox site (no sensitive bookmarks/tokens visible). Upload as **Unlisted** or **Public** on **YouTube** (< 5 min hard limit). Speak at a steady, confident pace.

### Scene 1 — Hook & Architecture (0:00 – 0:30)
- **On Screen:** Jira board showing issue `PAY-142` (`Priority: High`, status `In Review`) + quick glance at ReleaseGate Admin Page (`ReleaseGate Policy & SOC2 Export` showing `Runs on Atlassian (Zero External Egress)` and Active Policy SHA-256).
- **Boss Speaks:**
  > “Most teams treat SOC2 release controls in Jira like a honor system—‘Rollback: TBD’, self-approved tickets, and Friday afternoon deploys straight to production. Meet **ReleaseGate**: a 100% **Runs on Atlassian** Forge app that combines deterministic workflow blocking, a tamper-evident SHA-256 audit chain in Forge KVS, and a read-only **Rovo Compliance Copilot**—with zero external servers and zero data leaving Atlassian Cloud.”

### Scene 2 — Live Blocked Transition in Workflow Validator (0:30 – 1:15)
- **On Screen:** Open `PAY-142` (currently has `## Rollback Plan\nTBD`, no PR link, and assignee set as approver). Drag or transition status from `In Review` -> `In Production`. Jira blocks the transition and displays the red ReleaseGate validator error banner.
- **Boss Speaks:**
  > “Watch what happens when a developer tries to move `PAY-142` into `In Production`. The `ReleaseGate SOC2 Change Validator` runs fail-closed checks right inside Jira’s workflow transition. It immediately blocks the deploy because the rollback plan says ‘TBD’, there is no verified HTTPS pull request or CI evidence URL, and Separation of Duties forbids the assignee from self-approving.”

### Scene 3 — Rovo Compliance Copilot Pre-Flight & Remediation (1:15 – 2:10)
- **On Screen:** Open **Rovo Chat** in Jira, select **ReleaseGate Compliance Copilot**, and click/type: `Check if PAY-142 is ready for Production release`. Show Rovo invoking `evaluate-release-readiness` (`GET`) and returning the structured readiness verdict (`BLOCKED`) + exact remediation checklist.
- **Boss Speaks:**
  > “Instead of guessing which policy rule failed, the developer opens **ReleaseGate Compliance Copilot** in Rovo. Under the hood, our read-only `evaluate-release-readiness` Rovo action loads live issue fields, remote links, and active policy—never mutating Jira or storage. Rovo returns a deterministic `BLOCKED` verdict and an exact developer checklist: add a real 30-plus-character rollback plan, attach an HTTPS PR or CI link, and assign an independent reviewer.”

### Scene 4 — Fix, Re-Validate & Inline SHA-256 Audit Panel (2:10 – 3:00)
- **On Screen:** Edit `PAY-142`: paste real rollback commands (`Revert PR #418 via release workflow, disable settlement_retry_v2 flag, confirm queue < 50`), add a GitHub PR link (`https://github.com/acme/repo/pull/418`), and set an independent approver in `Approvers`. Transition `PAY-142` -> `In Production` (succeeds!). Scroll down to **ReleaseGate Audit Trail** Issue Panel showing `SHA-256 Chain Verified` badge, `#1 [BLOCK]` and `#2 [ALLOW]` entries with truncated SHA-256 hashes. Click `Export SOC2 CSV`.
- **Boss Speaks:**
  > “We update the rollback plan, attach the GitHub PR link, and add an independent approver. Now transitioning to `In Production` passes cleanly. Inside the `ReleaseGate Audit Trail` panel on `PAY-142`, both the initial `BLOCK` and the passing `ALLOW` events are cryptographically linked in chunked Forge KVS segments (`prevHash` to `entryHash`). With one click, we export OWASP-sanitized SOC2 CSV evidence.”

### Scene 5 — Rovo Cryptographic Audit Verification & Global Admin Export (3:00 – 3:35)
- **On Screen:** In Rovo Chat, ask: `Verify the SHA-256 SOC2 audit chain for PAY-142` (or workspace-wide). Show `verify-audit-chain` returning `valid: true`, `totalEntries`, and `headHash`. Briefly switch to `ReleaseGate Policy & SOC2 Export` Admin Page to show `Export Global SOC2 JSON` and `manifest.yml` scopes (`storage:app`, `read:jira-work`, `read:jira-user`, zero external egress).
- **Boss Speaks:**
  > “Auditors can even ask Rovo to run `verify-audit-chain` over chunked KVS segments to confirm zero tampering across every tracked issue. ReleaseGate runs 100% inside Atlassian Forge with read-only Jira scopes and zero external egress—giving software teams confidence to ship fast and pass audits on day one. Thank you!”

---

## Part 3: Exact 10-Minute Boss Deploy & Submit Runbook

> **Deadline Check:** Submit on Devpost before **2026-12-22 12:00 PM PT** (`2026-12-23 03:00` Vietnam time).  
> **Run all commands from:** `ventures/atlassian-forge-app/`

### Step 1 — Pre-Flight Auth & Dependencies (2 min)
```powershell
cd "ventures/atlassian-forge-app"
npm install
npx forge --version
npx forge login
```
*(Log in with your Atlassian Developer account and API token.)*

### Step 2 — Register App ID, Lint & Verify `Runs on Atlassian` Eligibility (2 min)
```powershell
npx forge register
npx forge lint
npx forge eligibility
```
Confirm:
- `manifest.yml` `app.id` is updated from `00000000-...` to your real `ari:cloud:ecosystem::app/...`.
- `forge lint` passes with `0` errors across `jira:workflowValidator`, `jira:issuePanel`, `jira:adminPage`, `rovo:agent`, `action`, and `function`.
- `forge eligibility` confirms eligible for **Runs on Atlassian** (0 external egress).

### Step 3 — Deploy & Install on Jira Cloud + Rovo Sandbox (3 min)
```powershell
npx forge deploy -e development
npx forge install --product jira -e development
```
When ready for production judge link / Marketplace sharing:
```powershell
npx forge deploy -e production
npx forge install --product jira -e production
npx forge install list
```
Generate your shareable Forge installation link in **Atlassian Developer Console (`https://developer.atlassian.com/console/myapps/`) -> Distribution -> Share link** (enable sharing so Devpost judges can install and test!).

### Step 4 — Configure Jira Workflow for Demo & Judging (2 min)
1. In your Jira Cloud test project (**Project Settings -> Workflows -> Edit Workflow**):
   - Select transition into `In Production` (or `Done`).
   - Add Validator -> **ReleaseGate SOC2 Change Validator** (`release-gate-validator`) -> **Publish**.
2. Create 1 sample ticket (e.g., `PAY-142`) with `Priority: High` and verify:
   - Transition blocks without Rollback Plan / PR URL / independent Approver.
   - Rovo Agent **ReleaseGate Compliance Copilot** answers both `evaluate-release-readiness` (scoped `asUser()`) and `verify-audit-chain` (`Verify the audit chain for PAY-142` AND workspace-wide `Verify the audit chain across the workspace` while logged in as Jira site admin — confirm `/rest/api/3/mypermissions?permissions=ADMINISTER` passes cleanly with `read:jira-work` before recording Scene 5!).
   - **ReleaseGate Audit Trail** Issue Panel displays verified SHA-256 chain and exports CSV/JSON.

### Step 5 — Submit on Devpost & Bonus Tracks (1 min)
1. Upload the <4-minute demo video to **YouTube** (Unlisted or Public).
2. Open **`https://codegeist2026.devpost.com/`**, click **Enter a Submission**.
3. Paste Part 1 above into the Devpost form, attach:
   - Public/Unlisted YouTube demo link
   - Forge Developer Console installation link (and clear setup notes from Step 4)
   - Track: **Apps for Software Teams**
   - Bonus Tracks: **Best Agents (Rovo / Assignable Agents)** + (**Best Marketplace Published App** if you submit your Marketplace listing before deadline!)
4. Double-check submission confirmation email before **2026-12-22 12:00 PM PT**.
