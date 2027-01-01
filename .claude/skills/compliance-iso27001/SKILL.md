---
name: compliance-iso27001
description: Audit the codebase and infrastructure for ISO/IEC 27001:2022 readiness. Run when the application owner requests an ISMS gap analysis, before engaging a certification body, or after major infrastructure changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# ISO/IEC 27001:2022 Readiness Assessment

Audit the application against ISO/IEC 27001:2022 (Information Security Management System). ISO 27001 is a certifiable standard that specifies requirements for establishing, implementing, maintaining and continually improving an ISMS. Annex A controls (from ISO 27002:2022) are grouped into four themes.

## Context

- **Standard:** ISO/IEC 27001:2022 with Annex A controls from ISO/IEC 27002:2022.
- **Certification:** Issued by an accredited certification body after Stage 1 (documentation review) and Stage 2 (implementation audit). Valid for 3 years with annual surveillance audits.
- **Annex A structure (2022):** 93 controls in four themes — Organisational (37), People (8), Physical (14), Technological (34).
- **Scope:** The ISMS scope defines which parts of the organisation, processes and systems are covered. For a SaaS product, this typically includes the application, infrastructure, development process, support and the team operating them.
- **Risk-based:** ISO 27001 requires a risk assessment to determine which Annex A controls apply. Controls can be excluded with justification in the Statement of Applicability (SoA).

## Step 1 — ISMS scope definition

Define what the ISMS covers:

1. **Read all source files** — server routes, middleware, database schemas, background jobs, client code, infrastructure config, CI/CD pipeline, documentation.
1. **Document the scope:**

| Item | In scope | Justification |
|---|---|---|
| Application code (API, client) | Yes/No | |
| Infrastructure (hosting, DNS, CDN) | Yes/No | |
| Development process (CI/CD, code review) | Yes/No | |
| Data stores (Postgres, Redis, backups) | Yes/No | |
| Third-party services (SES, Razorpay, etc.) | Yes/No | |
| Team and personnel | Yes/No | |
| Physical offices | Yes/No | |

## Step 2 — Risk assessment

Identify information security risks:

1. **Asset inventory** — list information assets (data, systems, services, people).
1. **Threat identification** — for each asset, identify threats (unauthorised access, data loss, service outage, insider threat).
1. **Vulnerability identification** — for each threat, identify vulnerabilities in the codebase or infrastructure.
1. **Risk evaluation** — assess likelihood and impact.

| Asset | Threat | Vulnerability | Likelihood | Impact | Risk level | Treatment |
|---|---|---|---|---|---|---|
Use: Likelihood (1–5), Impact (1–5), Risk = Likelihood x Impact. Treatment: Mitigate, Accept, Transfer, Avoid.

## Step 3 — Annex A control audit

Audit the codebase and infrastructure against the four Annex A themes. For each control, assess whether it is implemented, partially implemented, missing, or not applicable.

### A.5 — Organisational controls (37 controls)

Key controls to check:

- [ ] **A.5.1** Information security policies — documented and approved.
- [ ] **A.5.2** Information security roles and responsibilities — defined and assigned.
- [ ] **A.5.3** Segregation of duties — separation between dev, ops and admin roles.
- [ ] **A.5.7** Threat intelligence — process to gather and act on threat information.
- [ ] **A.5.8** Information security in project management — security considered in development lifecycle.
- [ ] **A.5.9** Inventory of information and associated assets — maintained and current.
- [ ] **A.5.10** Acceptable use of information assets — policy documented.
- [ ] **A.5.14** Information transfer — secure channels for data transmission.
- [ ] **A.5.15** Access control — policy documented and enforced.
- [ ] **A.5.17** Authentication information — password/key management policy.
- [ ] **A.5.22** Monitoring and review of supplier services — third-party oversight.
- [ ] **A.5.23** Information security for cloud services — cloud provider controls documented.
- [ ] **A.5.24** Incident management planning — incident response plan exists.
- [ ] **A.5.25** Assessment and decision on information security events — triage process.
- [ ] **A.5.26** Response to information security incidents — response procedures.
- [ ] **A.5.27** Learning from information security incidents — post-mortem process.
- [ ] **A.5.28** Collection of evidence — forensic readiness.
- [ ] **A.5.29** Information security during disruption — continuity planning.
- [ ] **A.5.30** ICT readiness for business continuity — disaster recovery.
- [ ] **A.5.31** Legal, statutory, regulatory and contractual requirements — compliance register.
- [ ] **A.5.34** Privacy and protection of PII — alignment with DPDP/GDPR.
- [ ] **A.5.36** Conformance with policies, rules and standards — internal audit process.

### A.6 — People controls (8 controls)

- [ ] **A.6.1** Screening — background checks for personnel with access.
- [ ] **A.6.2** Terms and conditions of employment — security clauses in contracts.
- [ ] **A.6.3** Information security awareness, education and training — training programme.
- [ ] **A.6.4** Disciplinary process — for security policy violations.
- [ ] **A.6.5** Responsibilities after termination — access revocation, NDA continuation.
- [ ] **A.6.6** Confidentiality or non-disclosure agreements — NDAs in place.
- [ ] **A.6.7** Remote working — security controls for remote access.
- [ ] **A.6.8** Information security event reporting — reporting mechanism for personnel.

### A.7 — Physical controls (14 controls)

- [ ] **A.7.1** Physical security perimeters — documented (for cloud: provider attestation).
- [ ] **A.7.9** Security of assets off-premises — laptop/device security policy.
- [ ] **A.7.10** Storage media — handling and disposal procedures.
- [ ] **A.7.14** Secure disposal or re-use of equipment — data wiping procedures.

### A.8 — Technological controls (34 controls)

- [ ] **A.8.1** User endpoint devices — device management and security.
- [ ] **A.8.2** Privileged access rights — admin access restricted and monitored.
- [ ] **A.8.3** Information access restriction — RBAC implemented.
- [ ] **A.8.4** Access to source code — repository access controls.
- [ ] **A.8.5** Secure authentication — MFA, strong passwords, session management.
- [ ] **A.8.7** Protection against malware — container scanning, dependency auditing.
- [ ] **A.8.8** Management of technical vulnerabilities — patching cadence, vulnerability scanning.
- [ ] **A.8.9** Configuration management — hardened configurations documented.
- [ ] **A.8.10** Information deletion — data retention and deletion mechanisms.
- [ ] **A.8.11** Data masking — PII masking in non-production environments.
- [ ] **A.8.12** Data leakage prevention — logging, monitoring for data exfiltration.
- [ ] **A.8.13** Information backup — backup procedures, tested restoration.
- [ ] **A.8.14** Redundancy of information processing — failover, high availability.
- [ ] **A.8.15** Logging — audit trails for security events.
- [ ] **A.8.16** Monitoring activities — alerting on anomalies.
- [ ] **A.8.17** Clock synchronisation — NTP across systems.
- [ ] **A.8.20** Network security — firewall rules, segmentation.
- [ ] **A.8.21** Security of network services — TLS, certificate management.
- [ ] **A.8.22** Segregation of networks — CDE isolation, staging vs production.
- [ ] **A.8.23** Web filtering — outbound traffic controls if applicable.
- [ ] **A.8.24** Use of cryptography — encryption standards documented (AES-256, TLS 1.2+).
- [ ] **A.8.25** Secure development lifecycle — SDLC security practices.
- [ ] **A.8.26** Application security requirements — security requirements in design.
- [ ] **A.8.27** Secure system architecture and engineering — security architecture documented.
- [ ] **A.8.28** Secure coding — coding standards, OWASP Top 10 addressed.
- [ ] **A.8.29** Security testing in development and acceptance — SAST, DAST, penetration testing.
- [ ] **A.8.30** Outsourced development — third-party code review requirements.
- [ ] **A.8.31** Separation of development, test and production — environment isolation.
- [ ] **A.8.32** Change management — documented change process.
- [ ] **A.8.33** Test information — test data management, no production data in test.
- [ ] **A.8.34** Protection of information systems during audit testing — audit safeguards.

## Step 4 — Statement of Applicability (SoA)

Produce a Statement of Applicability table:

| Control | Title | Applicable | Justification | Implementation status |
|---|---|---|---|---|

For each of the 93 Annex A controls, state whether it applies and its current status (Implemented, Partially implemented, Missing, Not applicable).

## Step 5 — Third-party and supplier audit

For every third-party service:

1. **List all suppliers** — hosting, payment, email, CDN, error tracking, analytics.
1. **For each supplier**, check: ISO 27001 or equivalent attestation (SOC 2, CSA STAR), service agreement with security clauses, data processing agreement, regular review of supplier security posture.

1. **Produce a supplier table:**

| Supplier | Service | ISO 27001 / SOC 2 | Agreement | DPA | Last reviewed |
|---|---|---|---|---|---|

## Step 6 — Document findings

Use this format for each finding:

````markdown
### [ISO-NNN] Finding Name

**Control:** ISO 27001:2022, Annex A control A.X.Y (control title).

**Requirement:** One-line description of the control objective.

**Current state:** What the application does (or doesn't do) today.

**Gap:** What is missing — control not designed, not implemented, or not evidenced.

**Risk:** Certification failure risk, business risk, or customer trust impact.

**Priority:** Critical | High | Medium | Low

**Recommendation:** Specific action to close the gap, with evidence to collect.

**Patch:** (if the fix is a code or config change)

```diff
- old line
+ new line
```

**Cross-reference:** Link to related AppSec, DPDP, GDPR, PCI DSS or SOC 2 finding if applicable.
````

## Step 7 — Priority classification

| Priority | Meaning |
|---|---|
| Critical | Would result in major nonconformity at Stage 2 audit; must fix before certification |
| High | Minor nonconformity or observation that weakens the ISMS |
| Medium | Opportunity for improvement that strengthens the ISMS |
| Low | Best practice; auditor unlikely to flag but worth implementing |

## Step 8 — Assemble the report

Write the report with:

1. **Summary** — ISMS scope, date, methodology, finding counts by priority
1. **Risk assessment** — table from Step 2
1. **Findings** — ordered Critical to Low, each in the format above
1. **Statement of Applicability summary** — count of applicable vs not-applicable controls, implementation status breakdown
1. **Supplier inventory** — table from Step 5
1. **Appendix A** — Annex A control reference table
1. **Appendix B** — Cross-reference with DPDP, GDPR, PCI DSS and SOC 2 findings

## Rules

- Read ALL source files, configuration, Docker setup, CI pipeline and client code before writing findings.
- Every finding MUST cite the specific Annex A control it relates to (e.g. A.8.25).
- Every finding MUST include a concrete recommendation, not just "implement the control."
- Every finding MUST specify what evidence the auditor would expect at Stage 2.
- Include diff patches where the fix is a code or config change.
- Never fabricate findings. If a category has no issues, say so.
- Write the report into `docs/compliance-iso27001-report.md`. Replace the existing report entirely — the file always reflects the current readiness posture.
- Cross-reference with the AppSec, DPDP, GDPR, PCI DSS and SOC 2 assessments — findings that overlap should be linked, not duplicated.
- ISO 27001 is about the management system, not just technical controls. Findings should cover policies, processes and documentation gaps as well as technical ones.
- Include these appendixes at the end of the report:

## Appendix A — Annex A Control Reference

| Control | Title | Cited in |
|---|---|---|
Map each Annex A control cited in the findings to its title and finding IDs.

## Appendix B — Compliance Cross-Reference

| ISO 27001 Control | ISO 27001 Obligation | DPDP Equivalent | GDPR Equivalent | PCI DSS Equivalent | SOC 2 Equivalent | Notes |
|---|---|---|---|---|---|---|
Map each finding to its equivalents across other frameworks (or "No direct equivalent") with a short note.
