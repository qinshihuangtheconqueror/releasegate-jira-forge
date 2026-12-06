# ReleaseGate for Jira Cloud — Deterministic SOC2 Change-Control & Tamper-Evident Audit Chain

> **Architecture Status:** `Runs on Atlassian` eligible (Zero External Egress, `$0` external hosting COGS)  
> **Runtime:** Atlassian Forge `nodejs22.x` (`@forge/api`, `@forge/kvs`, `@forge/react`, `@forge/resolver`)  
> **Gate Reminder:** Complete **Atlassian Partner KYC + Written W-8BEN Withholding Confirmation** (Section 5 below) before the **2027-01-15** Go/No-Go gate.

---

## 1. Why ReleaseGate? (Deterministic Wedge)

Atlassian Rovo handles generic text summarization, which makes "AI issue summarizer" Marketplace apps vulnerable to platform bundling. **ReleaseGate** solves a **hard compliance and audit requirement** that LLMs cannot replace:

1. **Non-Placeholder Rollback Plan Enforcement (`src/policyEngine.ts`):** Requires a `Rollback Plan` section (plain text, Jira Wiki markup, Atlassian Document Format JSON, or `customfield_rollback_plan`) with >= 30 meaningful characters and >= 4 distinct terms, explicitly rejecting `"TBD"`, `"TODO"`, `"N/A"`, `"None"`, `"Pending"`, and unfinished markers.
2. **PR / CI Test Evidence URL Gate:** Blocks `High` / `Highest` / `Critical` / `Blocker` / `P0` / `P1` issues and all production transitions unless a valid `https://` PR, commit, or CI run URL exists in `customfield_evidence_url`, Jira Remote Links, or issue description (rejecting `http://`, localhost/private hosts, and `/tbd` placeholders).
3. **Change-Freeze Calendar Window Blocker:** Enforces recurring weekly freeze windows in any configured IANA timezone (default: **Friday 16:00 -> Monday 08:00 UTC**) plus explicit ISO holiday blackout ranges, bypassing **only** when BOTH the `emergency_override` label is present AND **2 independent eligible approvers** sign off.
4. **Separation-of-Duties (SoD) Enforcement:** Deterministically blocks self-approval (`approverAccountId === assigneeAccountId` or `approverAccountId === reporterAccountId`), including preventing an assignee/reporter from acting as one of the two emergency override approvers.
5. **Tamper-Evident SHA-256 Hash-Chained Audit Log (`src/auditChain.ts`):** Every `ALLOW`, `BLOCK`, and `SKIP_UNGATED` decision appends an immutable hash-chained record (`prevHash -> entryHash` over canonical JSON of `seq`, `issueKey`, `transition`, `targetStatus`, `decision`, `policyHash`, `timestamp`, `approver`, `actor`, `failedReasons`, `overrideUsed`) into Forge Storage (`@forge/kvs`), paired with `verifyAuditChain(...)` and OWASP-hardened `exportSoc2Csv(...)` / `exportSoc2Json(...)`.

---

## 2. `Runs on Atlassian` Zero-Egress Security Posture

Enterprise security reviews stall when third-party Marketplace apps send Jira data off-platform. ReleaseGate is engineered to satisfy **Runs on Atlassian** automatically:

| Control | ReleaseGate Configuration | Benefit |
|---|---|---|
| **External Egress (`permissions.external`)** | **NONE (0 external fetch/analytics/image domains)** | Zero data leaves Atlassian Cloud; passes strict enterprise InfoSec reviews |
| **Remotes / Connect / Custom Providers** | **NONE** | Qualifies for `Runs on Atlassian` badge (`forge eligibility`) |
| **Storage** | `@forge/kvs` (`storage:app`) with bounded `<= 40 KB` segments | Hosted inside Atlassian infrastructure; never hits single-item 240 KiB KVS cap |
| **Privilege Separation** | Split `issue-panel-resolver` (read-only) vs `admin-policy-resolver` (`moduleKey` verified) | Issue viewers cannot mutate policies or read cross-issue/global audit logs |
| **Jira Scopes** | `read:jira-work`, `read:jira-user`, `storage:app` | Least-privilege read-only Jira access; no write scopes required |
| **Hosting COGS** | **`$0 / month`** | No AWS/VPS/Postgres infrastructure to maintain or secure |
| **CSV Formula Injection Defense** | `sanitizeCsvCell()` prefixes `' ` on `=`, `+`, `-`, `@`, `\t`, `\r` | Prevents Excel/Sheets payload execution on SOC2 audit exports |

---

## 3. Deployment Guide (`forge register && forge deploy`)

### Prerequisites
- Node.js `22.x`
- Atlassian Forge CLI installed globally:
  ```bash
  npm install -g @forge/cli@latest
  forge login
  ```
- A free Atlassian Developer Jira Cloud sandbox site (`https://developer.atlassian.com`).

### Step-by-Step Build & Deploy
1. **Install dependencies inside the Forge app directory:**
   ```bash
   cd ventures/atlassian-forge-app
   npm install
   ```
2. **Register your app with Atlassian** (replaces the placeholder UUID in `manifest.yml` with your real `ari:cloud:ecosystem::app/...` ID):
   ```bash
   forge register
   ```
3. **Verify manifest lint & `Runs on Atlassian` eligibility:**
   ```bash
   forge lint
   forge eligibility
   ```
   Confirm `forge eligibility` reports zero external egress blockers and eligible for **Runs on Atlassian**.
4. **Deploy to Development / Production environment:**
   ```bash
   forge deploy
   ```
5. **Install onto your Jira Cloud test site:**
   ```bash
   forge install --product jira
   ```
6. **Attach the Workflow Validator in Jira Cloud:**
   - Open **Project Settings -> Workflows -> Edit Workflow** (company-managed project).
   - Select the transition into `In Production` / `Ready for Production` / `Done`.
   - Click **Validators -> Add validator -> ReleaseGate SOC2 Change Validator** (`release-gate-validator`).
   - Publish the workflow.
7. **Configure Policy & Export SOC2 Evidence:**
   - Navigate to **Jira Apps -> Manage your apps -> ReleaseGate Policy & SOC2 Export** (`useAsConfig: true`) to customize freeze timezone, holiday blackouts, rollback minimum length, and export global CSV/JSON evidence.

---

## 4. Marketplace Pricing & Unit Economics

| Jira Cloud Seat Tier | Proposed Price | Notes |
|---|---|---|
| **1 – 10 users** | **Free ($0)** | Frictionless bottom-up adoption & Marketplace review velocity |
| **11+ users (Standard)** | **$2.50 / user / month** | Predictable mid-market SOC2 wedge (e.g., 100 seats = `$250/mo`, 400 seats = `$1,000/mo`) |
| **Annual Billing** | **$25.00 / user / year** | ~17% discount (`2 months free`), upfront annual cash |

### Revenue Share & Margin Math
- **Atlassian Marketplace Forge Incentive:** **0% Atlassian revenue share** up to **$1,000,000 USD** in lifetime partner Forge revenue (accelerated for `Runs on Atlassian` apps).
- **Gross Margin:** **~98–100%** before payment/withholding taxes (`$0` server hosting, `$0` external database, `$0` third-party LLM API token bills).
- **12-Month Milestone Target:** 10 paying 100-seat teams (`1,000` paid seats) = **$2,500/mo MRR** (`~$30,000 ARR`), representing ~$110k+ transferable micro-SaaS asset value at standard Marketplace multiples if sustained with low churn.

---

## 5. Action Required Before Paid Listing: Atlassian Partner Support W-8BEN Ticket

> **HARD GATE (2027-01-15):** Do **NOT** publish as *Paid via Atlassian* until Atlassian Partner Support confirms your exact US withholding rate and Vietnam payout rail in writing.

Submit via **Atlassian Developer & Marketplace Support (ECOHELP)**:
- Portal: `https://ecosystem.atlassian.net/servicedesk/customer/portals` (choose **Marketplace Vendor / Partner Support -> Account, Tax & Payouts**)
- Also cross-check: `https://developer.atlassian.com/platform/marketplace/getting-paid/`

### Copy-Paste Ticket for Boss

**Summary / Subject:**  
`Tax Withholding & Payout Rail Clarification for Vietnam Individual Vendor (W-8BEN / Paid via Atlassian Forge App)`

**Description (Copy & Paste):**
```text
Hello Atlassian Marketplace Partner Support,

I am an independent software developer preparing to publish a "Runs on Atlassian" Forge app on the Atlassian Marketplace as "Paid via Atlassian" under an individual vendor account. Before completing paid onboarding, I would appreciate written clarification on the following tax withholding and payout questions for a Vietnam tax resident:

1. US Tax Withholding Rate (Form W-8BEN):
   - As an individual developer residing and performing 100% of software development outside the United States (in Vietnam, which currently does not have an in-force US income tax treaty), what US withholding tax rate (0% vs 30%) will Atlassian apply to my "Paid via Atlassian" Forge cloud app subscription sales once a valid Form W-8BEN is submitted?
   - Specifically, does Atlassian treat Marketplace cloud app subscription payouts to a non-US vendor as non-US-source income (0% withholding with W-8BEN), or as US-source royalties subject to 30% statutory withholding?

2. Form W-8BEN Taxpayer Identification Number (TIN):
   - Is my Vietnamese personal Tax Identification Number (Ma so thue ca nhan) accepted in Line 6a (Foreign TIN) of Form W-8BEN without requiring a US ITIN or EIN?
   - Where should I upload or attach the signed Form W-8BEN during Vendor Verification (Partner Portal vs this ECOHELP ticket)?

3. Payout Rails to Vietnam:
   - Which payout methods are currently supported for individual vendors in Vietnam (USD SWIFT bank wire, Payoneer, or Hyperwallet), and what are the minimum payout thresholds and per-payout fees?

Thank you for your written confirmation so I can complete vendor compliance accurately.

Best regards,
[Your Full Legal Name]
[Personal Email]
Vietnam
```
