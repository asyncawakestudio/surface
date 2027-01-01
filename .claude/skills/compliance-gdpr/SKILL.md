---
name: compliance-gdpr
description: Audit the codebase and infrastructure for EU General Data Protection Regulation (GDPR) readiness. Run when the application owner requests a GDPR compliance check, before serving EU users, or after major data-handling changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# GDPR Compliance Assessment

Audit the application against the EU General Data Protection Regulation (Regulation 2016/679). GDPR applies when the controller or processor is established in the EU, or when offering goods/services to or monitoring the behaviour of data subjects in the EU — regardless of where the business is located.

## Context

- **Effective:** 25 May 2018. Fully enforceable.
- **Personal data under GDPR:** Any information relating to an identified or identifiable natural person — email addresses, names, IP addresses, device identifiers, cookies, online identifiers, location data.
- **Penalties:** Up to €20 million or 4% of annual global turnover, whichever is higher.
- **Key roles:** Controller (you decide purposes and means), Processor (third parties processing on your behalf), Data Subject (the user).

## Step 1 — Lawful basis inventory

GDPR requires a lawful basis for every processing activity (Article 6). Map each data processing operation to one of:

1. **Read all source files** — server routes, middleware, database schemas, background jobs, client code, legal pages.
1. **For each processing activity**, document:
   - What data is processed
   - Purpose of processing
   - Lawful basis claimed (consent, contract, legitimate interest, legal obligation, vital interest, public task)
   - If consent: how obtained, how withdrawn, is it freely given / specific / informed / unambiguous?
   - If legitimate interest: has a Legitimate Interest Assessment (LIA) been documented?

1. **Produce a lawful basis table:**

| Processing activity | Data | Lawful basis (Art. 6) | Evidence | Gap |
|---|---|---|---|---|

## Step 2 — Data Subject rights (Articles 12–23)

GDPR grants these rights. Check implementation of each:

- [ ] **Right of access (Art. 15)** — Can data subjects obtain confirmation and a copy of their personal data? Machine-readable format available?
- [ ] **Right to rectification (Art. 16)** — Can data subjects correct inaccurate data?
- [ ] **Right to erasure / right to be forgotten (Art. 17)** — Can data subjects request deletion? Does deletion cascade to backups, logs, processors?
- [ ] **Right to restriction of processing (Art. 18)** — Can data subjects restrict processing while accuracy is contested or processing is unlawful?
- [ ] **Right to data portability (Art. 20)** — Can data subjects receive their data in a structured, commonly used, machine-readable format?
- [ ] **Right to object (Art. 21)** — Can data subjects object to processing based on legitimate interest or direct marketing?
- [ ] **Automated decision-making (Art. 22)** — Are there any automated decisions with legal or significant effects? If so, is human intervention available?

For each right, note whether it is:

- **Implemented** — endpoint/UI exists and works
- **Partial** — some mechanism exists but incomplete
- **Missing** — no implementation

Response deadline: one month from receipt of request (extendable by two months for complex requests).

## Step 3 — Consent mechanism audit (Article 7)

Where consent is the lawful basis:

- [ ] **Freely given** — Consent is not bundled with acceptance of terms. Service is not conditional on consent to unnecessary processing.
- [ ] **Specific** — Separate consent for each distinct purpose.
- [ ] **Informed** — Controller identity, purpose, right to withdraw clearly stated before consent.
- [ ] **Unambiguous** — Clear affirmative action (no pre-ticked boxes, no silence = consent).
- [ ] **Withdrawable** — Easy to withdraw, as easy as to give. Withdrawal does not affect lawfulness of prior processing.
- [ ] **Record** — Consent timestamped and stored: who, what, when, how.
- [ ] **Children** — If offering information society services to children under 16 (or lower age set by member state, minimum 13): verifiable parental consent obtained.

## Step 4 — Controller obligations (Articles 24–43)

- [ ] **Privacy by design and by default (Art. 25)** — Data minimisation, pseudonymisation, default settings that limit processing.
- [ ] **Records of processing activities (Art. 30)** — Maintained if >250 employees OR processing is not occasional OR includes special categories. Document: purposes, data categories, recipients, transfers, retention, security measures.
- [ ] **Data Protection Impact Assessment (Art. 35)** — Required for high-risk processing (large-scale profiling, systematic monitoring, special categories). Has one been conducted?
- [ ] **Data Protection Officer (Art. 37)** — Required if core activities involve regular/systematic monitoring at scale or processing special categories at scale. Is one designated?
- [ ] **Breach notification (Art. 33–34)** — Notify supervisory authority within 72 hours of becoming aware. Notify data subjects without undue delay if high risk. Is there a documented incident response procedure?

## Step 5 — International transfers (Articles 44–50)

For every transfer of personal data outside the EEA:

1. **List all transfers** — cloud providers, CDNs, analytics, email services, payment processors.
1. **For each transfer**, check:
   - [ ] Is the destination country covered by an adequacy decision (Art. 45)?
   - [ ] If not, are Standard Contractual Clauses (SCCs) in place (Art. 46)?
   - [ ] Has a Transfer Impact Assessment (TIA) been conducted?
   - [ ] Does the processor's DPA cover GDPR obligations?
1. **Document transfer mechanisms:**

| Processor | Data transferred | Destination | Transfer mechanism | DPA in place |
|---|---|---|---|---|

## Step 6 — Privacy notice audit (Articles 13–14)

Review `/privacy` page for GDPR-required disclosures:

- [ ] **Controller identity and contact (Art. 13(1)(a))** — Name, address, contact details.
- [ ] **DPO contact (Art. 13(1)(b))** — If a DPO is designated.
- [ ] **Purposes and lawful basis (Art. 13(1)(c))** — Each purpose with its legal basis.
- [ ] **Legitimate interests (Art. 13(1)(d))** — Stated if that is the basis.
- [ ] **Recipients or categories (Art. 13(1)(e))** — Who receives personal data.
- [ ] **International transfers (Art. 13(1)(f))** — Destinations and safeguards.
- [ ] **Retention periods (Art. 13(2)(a))** — Per data category, or criteria used.
- [ ] **Data Subject rights (Art. 13(2)(b–d))** — All rights listed with exercise instructions.
- [ ] **Right to withdraw consent (Art. 13(2)(c))** — Clearly stated where consent is the basis.
- [ ] **Right to lodge complaint (Art. 13(2)(d))** — Supervisory authority contact.
- [ ] **Whether data provision is required (Art. 13(2)(e))** — Contractual/statutory requirement and consequences of not providing.
- [ ] **Automated decision-making (Art. 13(2)(f))** — Logic, significance, consequences.
- [ ] **Language** — Available in languages of EU member states where users are targeted.

## Step 7 — Processor agreements (Article 28)

For every sub-processor:

- [ ] **Written contract / DPA** — Covers: subject matter, duration, nature/purpose, data types, categories of data subjects, controller obligations/rights.
- [ ] **Processor acts only on instructions** — No independent processing.
- [ ] **Confidentiality** — Personnel authorised and bound.
- [ ] **Security measures (Art. 32)** — Appropriate technical and organisational measures.
- [ ] **Sub-processor approval** — Prior specific or general written authorisation for sub-processors.
- [ ] **Assistance with Data Subject rights** — Processor assists controller.
- [ ] **Deletion/return on termination** — Data deleted or returned after service ends.
- [ ] **Audit rights** — Controller can audit or inspect.

## Step 8 — Document findings

Use this format for each finding:

````markdown
### [GDPR-NNN] Finding Name

**Regulation:** GDPR Article X (name of the article).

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

**Cross-reference:** Link to related DPDP or AppSec finding if applicable.
````

## Step 9 — Priority classification

| Priority | Meaning |
|---|---|
| Critical | Direct violation of GDPR; enforceable now; high penalty risk |
| High | Required by GDPR; must fix before serving EU users |
| Medium | Best practice that strengthens compliance posture |
| Low | Defensive measure; reduces risk but not strictly required yet |

## Step 10 — Assemble the report

Write the report with:

1. **Summary** — scope, date, methodology, finding counts by priority
1. **Lawful basis inventory** — table from Step 1
1. **Findings** — ordered Critical → Low, each in the format above
1. **International transfer inventory** — table from Step 5
1. **Appendix A** — GDPR article reference table (articles cited in findings)
1. **Appendix B** — DPDP Act cross-reference (for dual compliance)

## Rules

- Read ALL source files, configuration, Docker setup, CI pipeline and client code before writing findings.
- Every finding MUST cite the specific GDPR Article it relates to.
- Every finding MUST include a concrete recommendation, not just "comply with GDPR."
- Include diff patches where the fix is a code change.
- Never fabricate findings. If a category has no issues, say so.
- Write the report into `docs/compliance-gdpr-report.md`. Replace the existing report
  entirely — the file always reflects the current compliance posture.
- Cross-reference with the DPDP and AppSec assessments — findings that overlap should be linked, not duplicated.
- Include these appendixes at the end of the report:

## Appendix A — GDPR Article Reference

| Article | Requirement | Findings |
|---|---|---|
Map each GDPR article cited in the findings to its requirement and finding IDs.

## Appendix B — DPDP Cross-Reference

| GDPR finding | DPDP equivalent | Notes |
|---|---|---|
Map each GDPR finding to its DPDP equivalent (or "No DPDP equivalent") with a
short note on differences.
