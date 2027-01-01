---
name: compliance-dpdp
description: Audit the codebase and infrastructure for India's Digital Personal Data Protection (DPDP) Act 2023 readiness. Run when the application owner requests a DPDP compliance check, before launch, or after major data-handling changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# DPDP Act 2023 Compliance Assessment

Audit the application against India's Digital Personal Data Protection Act 2023 and its draft rules. The DPDP Act applies to any entity (Data Fiduciary) processing digital personal data of individuals in India.

## Context

- **Effective:** Provisions come into force in stages; consent and fiduciary obligations expected by mid-2027.
- **Personal data under DPDP:** Any data about an identifiable individual — email addresses, names, IP addresses, device identifiers, usage patterns.
- **Penalties:** Up to ₹250 crore per violation (no revenue-percentage cap).
- **Key roles:** Data Fiduciary (you), Data Processor (sub-processors like AWS, Razorpay), Data Principal (the user).

## Step 1 — Data flow inventory

Map every piece of personal data the application collects, stores, processes or transmits:

1. **Read all source files** — server routes, middleware, database schemas, background jobs, client code.
1. **For each personal data point**, document:
   - What data (email, name, IP, device fingerprint, OTP, session ID, usage logs)
   - Where collected (signup, login, API call, background job)
   - Where stored (Postgres table/column, Redis key, session store, logs, third-party)
   - How long retained (explicit TTL, indefinite, configurable)
   - Who has access (application code, admin panel, database direct access)
   - Whether transmitted to third parties (SES, Razorpay, analytics, error tracking)

1. **Produce a data flow table:**

| Data point | Collection point | Storage location | Retention | Third-party transfer | Lawful purpose |
|---|---|---|---|---|---|

## Step 2 — Consent mechanism audit

The DPDP Act requires free, specific, informed and unambiguous consent before processing personal data.

Check the codebase for:

- [ ] **Consent collection** — Is there a clear consent prompt at signup/data collection? Not buried in ToS.
- [ ] **Granular consent** — Can users consent to specific processing purposes separately?
- [ ] **Consent record** — Is consent timestamped and stored (who consented, to what, when)?
- [ ] **Consent withdrawal** — Can users withdraw consent? Does withdrawal stop processing?
- [ ] **Pre-checked boxes** — Are there any pre-checked consent checkboxes? (Not permitted under DPDP.)
- [ ] **Minor's data** — If collecting data from users under 18, is verifiable parental consent obtained? Is behavioral monitoring of minors disabled?

## Step 3 — Data Principal rights

The DPDP Act grants Data Principals these rights. Check implementation:

- [ ] **Right to access** — Can users request a summary of their personal data and processing activities? Is there an endpoint or UI for this?
- [ ] **Right to correction** — Can users correct inaccurate data?
- [ ] **Right to erasure** — Can users request deletion of their data? Does deletion cascade to backups, logs, third-party processors?
- [ ] **Right to grievance redressal** — Is a grievance mechanism available? Is there a designated person or email?
- [ ] **Right to nominate** — Can users nominate someone to exercise rights on their behalf (in case of death/incapacity)?

For each right, note whether it is:

- **Implemented** — endpoint/UI exists and works
- **Partial** — some mechanism exists but incomplete
- **Missing** — no implementation

## Step 4 — Data Fiduciary obligations

Check compliance with fiduciary duties:

- [ ] **Purpose limitation** — Is data used only for the purpose it was collected for? Are there any secondary uses (analytics, marketing) without separate consent?
- [ ] **Data minimisation** — Is only necessary data collected? Flag any over-collection (e.g., `SELECT *` fetching unnecessary columns).
- [ ] **Storage limitation** — Is there a defined retention period? Are expired records deleted automatically?
- [ ] **Accuracy** — Are there mechanisms to keep data accurate and up to date?
- [ ] **Security safeguards** — Encryption at rest and in transit, access controls, logging, incident response plan.
- [ ] **Breach notification** — Process to notify the Data Protection Board and affected Data Principals "without delay." Check if there's a documented procedure.
- [ ] **Grievance officer** — Is a grievance officer designated with contact details publicly available?

## Step 5 — Third-party processor audit

For every third-party that receives personal data:

1. **List all processors** — AWS (SES, S3, Lightsail), Razorpay, error tracking, analytics, CDN.
1. **For each processor**, check:
   - [ ] Is there a Data Processing Agreement (DPA) or equivalent contractual clause?
   - [ ] Does the processor's data residency comply with DPDP cross-border rules?
   - [ ] Can data be recalled or deleted from the processor on user request?
   - [ ] Is the processor's security posture documented?

1. **Cross-border transfers** — The DPDP Act permits transfers to all countries except those the government restricts. Document where data flows geographically (AWS region, Razorpay's processing location).

## Step 6 — Privacy notice and policy audit

Review `/terms` and `/privacy` pages:

- [ ] **Identity of fiduciary** — Name and contact details of the Data Fiduciary.
- [ ] **Purpose of processing** — Each purpose listed clearly, in plain language.
- [ ] **Data collected** — Specific categories listed (not vague "we may collect").
- [ ] **Retention periods** — Stated for each category.
- [ ] **Rights of Data Principals** — All five rights listed with how to exercise them.
- [ ] **Grievance officer** — Name/designation and contact details.
- [ ] **Language** — Available in English and Hindi (DPDP requires notices in languages specified in the Eighth Schedule of the Constitution, as applicable).

## Step 7 — Document findings

Use this format for each finding:

````markdown
### [DPDP-NNN] Finding Name

**Regulation:** DPDP Act 2023, Section X (name of the section).

**Obligation:** One-line description of the legal requirement.

**Current state:** What the application does (or doesn't do) today.

**Gap:** What is missing or non-compliant.

**Risk:** Penalty exposure, business risk, or customer trust impact.

**Priority:** Critical | High | Medium | Low

**Recommendation:** Specific action to close the gap.

**Patch:** (if the fix is a code change)

```diff
- old line
+ new line
```

**Cross-reference:** Link to related AppSec finding (e.g. APPSEC-001) if applicable.
````

## Step 8 — Priority classification

| Priority | Meaning |
|---|---|
| Critical | Direct penalty risk; must fix before launch |
| High | Required by DPDP but enforcement timeline allows short delay |
| Medium | Best practice that strengthens compliance posture |
| Low | Defensive measure; reduces risk but not strictly required yet |

## Step 9 — Assemble the report

Write the report with:

1. **Summary** — scope, date, methodology, finding counts by priority
1. **Data flow inventory** — table from Step 1
1. **Findings** — ordered Critical → Low, each in the format above
1. **Third-party processor inventory** — table from Step 5
1. **Appendix A** — DPDP Act section reference table (sections cited in findings)
1. **Appendix B** — Comparison with GDPR equivalents (for future cross-compliance)

## Rules

- Read ALL source files, configuration, Docker setup, CI pipeline and client code before writing findings.
- Every finding MUST cite the specific DPDP Act section it relates to.
- Every finding MUST include a concrete recommendation, not just "comply with the Act."
- Include diff patches where the fix is a code change.
- Never fabricate findings. If a category has no issues, say so.
- Write the report into `docs/compliance-dpdp-report.md`. Replace the existing report
  entirely — the file always reflects the current compliance posture.
- Cross-reference with the AppSec assessment — security findings that also have DPDP implications should be linked, not duplicated.
- Include these appendixes at the end of the report:

## Appendix A — DPDP Act Section Reference

| Section | Title | Cited in |
|---|---|---|
Map each DPDP Act section cited in the findings to its title and finding IDs.

## Appendix B — GDPR Cross-Reference

| DPDP Section | DPDP Requirement | GDPR Equivalent | Notes |
|---|---|---|---|
Map each DPDP finding to its GDPR equivalent (or "No direct equivalent") with
a short note on differences.
