---
name: compliance-soc2
description: Audit the codebase and infrastructure for SOC 2 Type II readiness across the five Trust Services Criteria. Run when the application owner requests a SOC 2 readiness check, before engaging an auditor, or after major infrastructure changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# SOC 2 Type II Readiness Assessment

Audit the application against the AICPA Trust Services Criteria (TSC) for SOC 2 Type II. SOC 2 applies to any service organisation that stores, processes or transmits customer data. Type II covers the design AND operating effectiveness of controls over a review period (typically 3–12 months).

## Context

- **Standard:** AICPA Trust Services Criteria (2017, updated 2022). SOC 2 is not a certification — it is an attestation report issued by a CPA firm.
- **Type I vs Type II:** Type I evaluates control design at a point in time. Type II evaluates design AND operating effectiveness over a period. This skill prepares for Type II.
- **Trust Services Criteria (TSC):** Security (Common Criteria, required), Availability, Processing Integrity, Confidentiality, Privacy.
- **Audience:** Enterprise customers, procurement teams, investors requiring assurance.

## Step 1 — Scope and criteria selection

Determine which TSC categories apply:

1. **Read all source files** — server routes, middleware, database schemas, background jobs, client code, infrastructure config, CI/CD pipeline.
1. **Identify which criteria apply:**

| Criteria | Applies | Reason |
|---|---|---|
| Security (CC) | Always | Required for all SOC 2 reports |
| Availability | Yes/No | Does the service have uptime commitments or SLAs? |
| Processing Integrity | Yes/No | Does the service process transactions or data transformations? |
| Confidentiality | Yes/No | Does the service handle confidential business data? |
| Privacy | Yes/No | Does the service collect or process personal information? |

1. **Document the review period** — SOC 2 Type II covers a window (e.g. 6 months). Note the intended start and end dates.

## Step 2 — Security (Common Criteria) audit

The Common Criteria (CC series) are required. Audit against each control family:

### CC1 — Control environment

- [ ] Security policies documented and communicated.
- [ ] Organisational structure with defined security roles and responsibilities.
- [ ] Board/management oversight of security (for a startup: documented owner accountability).
- [ ] Code of conduct or acceptable use policy.

### CC2 — Communication and information

- [ ] Security policies accessible to all personnel.
- [ ] System changes communicated to affected parties.
- [ ] External communications about security (status page, incident notifications).
- [ ] Reporting channels for security concerns.

### CC3 — Risk assessment

- [ ] Risk assessment process documented and performed periodically.
- [ ] Risks identified, analysed and prioritised.
- [ ] Risk of fraud considered.
- [ ] Changes that could significantly impact controls are identified.

### CC4 — Monitoring activities

- [ ] Ongoing monitoring of controls (automated alerts, dashboards).
- [ ] Control deficiencies identified, reported and corrected.
- [ ] Monitoring scope covers infrastructure, application and third parties.

### CC5 — Control activities

- [ ] Logical access controls (RBAC, least privilege, MFA).
- [ ] Change management process (code review, approval, deployment pipeline).
- [ ] Infrastructure and application hardening.
- [ ] Segregation of duties where applicable.

### CC6 — Logical and physical access controls

- [ ] Unique user IDs for all system access.
- [ ] MFA enforced for production and administrative access.
- [ ] Access provisioning and de-provisioning procedures.
- [ ] Access reviews performed periodically.
- [ ] Encryption at rest (database, backups, secrets).
- [ ] Encryption in transit (TLS 1.2+).
- [ ] Physical access controls documented (for cloud: provider attestation).

### CC7 — System operations

- [ ] Vulnerability management (scanning, patching cadence).
- [ ] Incident detection and response plan.
- [ ] Incident response tested (tabletop exercises or post-mortems).
- [ ] Backup and recovery procedures documented and tested.
- [ ] System monitoring and alerting (uptime, errors, resource usage).

### CC8 — Change management

- [ ] Change management policy documented.
- [ ] All changes go through version control (Git).
- [ ] Code review required before merge.
- [ ] CI/CD pipeline enforces tests and linting before deployment.
- [ ] Emergency change procedures documented.
- [ ] Rollback procedures documented and tested.

### CC9 — Risk mitigation

- [ ] Third-party vendor risk assessments performed.
- [ ] Vendor agreements include security requirements.
- [ ] Business continuity and disaster recovery plans documented.

## Step 3 — Availability audit

If Availability is in scope:

- [ ] Uptime SLA defined and communicated to customers.
- [ ] System monitoring and alerting in place (health checks, synthetic monitoring).
- [ ] Disaster recovery plan documented with RTO and RPO.
- [ ] DR plan tested (failover drills or documented recovery tests).
- [ ] Capacity planning documented.
- [ ] Status page or incident communication channel available to customers.

## Step 4 — Processing Integrity audit

If Processing Integrity is in scope:

- [ ] Data processing is complete and accurate (input validation, output verification).
- [ ] Error handling and retry mechanisms documented.
- [ ] Processing logs capture inputs, outputs and errors.
- [ ] Data quality checks implemented (schema validation, constraint checks).
- [ ] Processing SLAs defined (response time, throughput).

## Step 5 — Confidentiality audit

If Confidentiality is in scope:

- [ ] Confidential information classified and labelled.
- [ ] Access to confidential data restricted by role.
- [ ] Confidential data encrypted at rest and in transit.
- [ ] Confidential data disposal procedures documented (retention and deletion).
- [ ] NDAs or confidentiality agreements with employees and contractors.

## Step 6 — Privacy audit

If Privacy is in scope:

- [ ] Privacy notice published and accessible.
- [ ] Consent mechanisms implemented for data collection.
- [ ] Data subject rights implemented (access, correction, deletion).
- [ ] Data retention and disposal policies enforced.
- [ ] Cross-reference with DPDP and GDPR findings for overlap.

## Step 7 — Evidence inventory

SOC 2 Type II requires evidence of controls operating over time. For each control, document:

| Control | Evidence type | Location | Collection frequency | Status |
|---|---|---|---|---|
| Access reviews | Access review logs | Admin panel / spreadsheet | Quarterly | Exists / Missing |
| Code reviews | PR merge history | GitHub | Per change | Exists / Missing |
| Vulnerability scans | Scan reports | CI pipeline / tool output | Quarterly | Exists / Missing |
| Incident response | Post-mortem docs | Internal docs | Per incident | Exists / Missing |
| Backup testing | Recovery test logs | Ops runbook | Annually | Exists / Missing |

## Step 8 — Document findings

Use this format for each finding:

````markdown
### [SOC2-NNN] Finding Name

**Criteria:** TSC CC/A/PI/C/P X.Y (criteria title).

**Requirement:** One-line description of the control objective.

**Current state:** What the application does (or doesn't do) today.

**Gap:** What is missing — control not designed, or not operating effectively.

**Risk:** Audit failure risk, customer trust impact, or business risk.

**Priority:** Critical | High | Medium | Low

**Recommendation:** Specific action to close the gap, with evidence to collect.

**Patch:** (if the fix is a code or config change)

```diff
- old line
+ new line
```

**Cross-reference:** Link to related AppSec, DPDP, GDPR or PCI DSS finding if applicable.
````

## Step 9 — Priority classification

| Priority | Meaning |
|---|---|
| Critical | Would result in qualified opinion from auditor; must fix before audit |
| High | Significant control gap that weakens the report |
| Medium | Best practice that strengthens SOC 2 posture |
| Low | Defensive measure; auditor unlikely to flag but worth implementing |

## Step 10 — Assemble the report

Write the report with:

1. **Summary** — scope, selected criteria, intended review period, methodology, finding counts by priority
1. **Criteria selection** — table from Step 1 with justification
1. **Findings** — ordered Critical to Low, each in the format above
1. **Evidence inventory** — table from Step 7
1. **Appendix A** — TSC criteria reference table
1. **Appendix B** — Cross-reference with DPDP, GDPR and PCI DSS findings

## Rules

- Read ALL source files, configuration, Docker setup, CI pipeline and client code before writing findings.
- Every finding MUST cite the specific TSC criteria it relates to (e.g. CC6.1, A1.2).
- Every finding MUST include a concrete recommendation, not just "implement the control."
- Every finding MUST specify what evidence the auditor would expect.
- Include diff patches where the fix is a code or config change.
- Never fabricate findings. If a category has no issues, say so.
- Write the report into `docs/compliance-soc2-report.md`. Replace the existing report entirely — the file always reflects the current readiness posture.
- Cross-reference with the AppSec, DPDP, GDPR and PCI DSS assessments — findings that overlap should be linked, not duplicated.
- SOC 2 is about demonstrating controls over time, not just point-in-time fixes. Recommendations should address both implementing the control AND collecting evidence of it operating.
- Include these appendixes at the end of the report:

## Appendix A — TSC Criteria Reference

| Criteria | Title | Cited in |
|---|---|---|
Map each TSC criteria cited in the findings to its title and finding IDs.

## Appendix B — Compliance Cross-Reference

| TSC Criteria | SOC 2 Obligation | DPDP Equivalent | GDPR Equivalent | PCI DSS Equivalent | Notes |
|---|---|---|---|---|---|
Map each SOC 2 finding to its equivalents across other frameworks (or "No direct equivalent") with a short note on differences.
