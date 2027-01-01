---
name: compliance-pci-dss
description: Audit the codebase and infrastructure for PCI DSS v4.0.1 readiness. Run when the application owner requests a PCI DSS compliance check, before accepting card payments, or after major payment-flow changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# PCI DSS v4.0.1 Compliance Assessment

Audit the application against the Payment Card Industry Data Security Standard v4.0.1. PCI DSS applies to any entity that stores, processes or transmits cardholder data (CHD) or sensitive authentication data (SAD).

## Context

- **Version:** PCI DSS v4.0.1 (March 2024); all requirements enforceable 31 March 2025.
- **Scope:** Any system component that stores, processes, transmits or could affect the security of CHD/SAD — including third-party payment processors.
- **Cardholder data (CHD):** Primary Account Number (PAN), cardholder name, expiration date, service code.
- **Sensitive authentication data (SAD):** Full track data, CVV/CVC, PIN/PIN block.
- **SAQ levels:** Most SaaS apps using a tokenising payment processor (Razorpay, Stripe) qualify for SAQ-A or SAQ-A-EP, not the full RoC.
- **Penalties:** Fines of $5,000–$100,000/month from card brands; loss of card-acceptance privileges; liability for fraudulent transactions.

## Step 1 — Scope and SAQ determination

Determine which SAQ type applies:

1. **Read all source files** — payment routes, checkout flows, webhooks, database schemas, client code that touches payment.
1. **Identify the payment integration model:**
   - **Redirect/iframe (SAQ-A)** — All payment pages hosted by the processor; your server never sees CHD.
   - **Direct POST / JS SDK (SAQ-A-EP)** — Your page collects card data but sends it directly to the processor; CHD transits your front-end but not your back-end.
   - **Server-side processing (SAQ-D)** — Your server receives and processes CHD directly.
1. **Document the determination:**

| Question | Answer |
|---|---|
| Does any server-side code handle raw PAN, CVV, or track data? | Yes/No |
| Does the front-end collect card details before sending to processor? | Yes/No |
| Is the checkout entirely hosted by the payment processor? | Yes/No |
| SAQ type | A / A-EP / D |

## Step 2 — Cardholder data flow mapping

Map every point where CHD or SAD could appear:

1. **For each data point**, document:
   - What data (PAN, cardholder name, expiry, CVV, token, transaction ID)
   - Where it enters the system (checkout page, webhook, API callback)
   - Where stored (database, logs, session, cache, error tracking, backups)
   - Whether encrypted (at rest, in transit, algorithm used)
   - Retention period (how long kept, deletion mechanism)
   - Who has access (application code, admin panel, database direct access)

1. **Produce a data flow table:**

| Data point | Entry point | Storage | Encrypted | Retention | Access |
|---|---|---|---|---|---|

1. **Flag any CHD/SAD storage that is not strictly necessary** — PCI DSS prohibits storing SAD after authorisation (Req 3.3).

## Step 3 — Requirement group audit

Audit the codebase and infrastructure against the 12 PCI DSS requirement groups:

### Req 1 — Network security controls

- [ ] Firewall/security group rules restrict inbound traffic to only necessary ports.
- [ ] Docker Compose does not publish database, cache or internal service ports.
- [ ] Network segmentation isolates the cardholder data environment (CDE) from other systems.

### Req 2 — Secure configurations

- [ ] Default passwords and accounts are changed or disabled.
- [ ] Unnecessary services, protocols and ports are disabled.
- [ ] System components are hardened (Docker base images, OS, web server).

### Req 3 — Protect stored account data

- [ ] No raw PAN stored unless business-justified and protected (encryption, truncation, hashing, tokenisation).
- [ ] SAD is never stored after authorisation — no CVV, full track data or PIN in database, logs or error tracking.
- [ ] If PAN is stored, encryption uses AES-256 or equivalent with proper key management.
- [ ] Data retention policy is defined and enforced (automated deletion of expired CHD).

### Req 4 — Protect data in transit

- [ ] TLS 1.2+ enforced for all transmission of CHD over public networks.
- [ ] No CHD sent via unencrypted channels (email, chat, unencrypted API).
- [ ] Certificate management is documented (expiry monitoring, renewal process).

### Req 5 — Malware protection

- [ ] Anti-malware deployed on systems commonly affected (if applicable for the hosting model).
- [ ] Container images scanned for vulnerabilities.

### Req 6 — Secure development

- [ ] Secure coding practices documented (OWASP Top 10 addressed).
- [ ] Code changes reviewed before production deployment.
- [ ] Public-facing web application protected (WAF, input validation, output encoding).
- [ ] Dependencies audited for known vulnerabilities (`npm audit`).
- [ ] Custom application code tested for common vulnerabilities.

### Req 7 — Restrict access by business need

- [ ] Access to CHD limited to personnel with business need.
- [ ] Role-based access control (RBAC) implemented.
- [ ] Default-deny access policy.

### Req 8 — Identify users and authenticate access

- [ ] Unique IDs assigned to each person with access.
- [ ] MFA for all administrative access to the CDE.
- [ ] Strong password/passphrase policies enforced.
- [ ] Session timeouts for inactive sessions.

### Req 9 — Restrict physical access

- [ ] Physical access controls documented (for cloud: provider's attestation referenced).
- [ ] Media handling procedures for any physical media containing CHD.

### Req 10 — Log and monitor

- [ ] Audit trails capture all access to CHD and system components.
- [ ] Logs include user identification, event type, date/time, success/failure, affected data.
- [ ] Logs protected from tampering (read-only, centralised logging).
- [ ] Logs reviewed regularly (daily review of security events).
- [ ] Time synchronisation across all systems.

### Req 11 — Test security regularly

- [ ] Vulnerability scans performed quarterly (ASV scan for external, internal scan).
- [ ] Penetration testing performed annually.
- [ ] Intrusion detection/prevention in place.
- [ ] File integrity monitoring on critical system files.

### Req 12 — Organisational policies

- [ ] Information security policy documented and reviewed annually.
- [ ] Incident response plan exists and is tested.
- [ ] Security awareness training for personnel.
- [ ] Third-party service provider compliance monitored.

## Step 4 — Third-party processor audit

For every third-party that handles CHD or affects CDE security:

1. **List all processors** — payment gateway (Razorpay, Stripe), hosting (AWS, Lightsail), CDN, error tracking, analytics.
1. **For each processor**, check:
   - [ ] Is the processor PCI DSS certified? What level/SAQ?
   - [ ] Is their Attestation of Compliance (AoC) or certificate on file?
   - [ ] Is there a written agreement defining security responsibilities?
   - [ ] Are they listed on the PCI SSC website or card brand service provider registries?

1. **Produce a processor table:**

| Processor | Role | PCI DSS certified | AoC on file | Responsibility split documented |
|---|---|---|---|---|

## Step 5 — Document findings

Use this format for each finding:

````markdown
### [PCI-NNN] Finding Name

**Requirement:** PCI DSS v4.0.1, Requirement X.Y.Z (requirement title).

**Obligation:** One-line description of the requirement.

**Current state:** What the application does (or doesn't do) today.

**Gap:** What is missing or non-compliant.

**Risk:** Penalty exposure, business risk, or data breach impact.

**Priority:** Critical | High | Medium | Low

**Recommendation:** Specific action to close the gap.

**Patch:** (if the fix is a code change)

```diff
- old line
+ new line
```

**Cross-reference:** Link to related AppSec or compliance finding (e.g. APPSEC-001, DPDP-001) if applicable.
````

## Step 6 — Priority classification

| Priority | Meaning |
|---|---|
| Critical | Direct CHD exposure or SAQ validation failure; must fix immediately |
| High | Requirement gap that would fail a QSA assessment |
| Medium | Best practice that strengthens PCI posture |
| Low | Defensive measure; reduces risk but not strictly required at current SAQ level |

## Step 7 — Assemble the report

Write the report with:

1. **Summary** — scope, SAQ determination, date, methodology, finding counts by priority
1. **Cardholder data flow** — table from Step 2
1. **Findings** — ordered Critical to Low, each in the format above
1. **Third-party processor inventory** — table from Step 4
1. **Appendix A** — PCI DSS requirement reference table
1. **Appendix B** — Cross-reference with DPDP and GDPR findings

## Rules

- Read ALL source files, configuration, Docker setup, CI pipeline and client code before writing findings.
- Every finding MUST cite the specific PCI DSS requirement it relates to (e.g. Req 3.3.1).
- Every finding MUST include a concrete recommendation, not just "comply with PCI DSS."
- Include diff patches where the fix is a code change.
- Never fabricate findings. If a category has no issues, say so.
- Write the report into `docs/compliance-pci-dss-report.md`. Replace the existing report entirely — the file always reflects the current compliance posture.
- Cross-reference with the AppSec, DPDP and GDPR assessments — findings that overlap should be linked, not duplicated.
- If the application uses a tokenising payment processor and never handles raw CHD, document that clearly and scope findings to SAQ-A/A-EP requirements only.
- Include these appendixes at the end of the report:

## Appendix A — PCI DSS Requirement Reference

| Requirement | Title | Cited in |
|---|---|---|
Map each PCI DSS requirement cited in the findings to its title and finding IDs.

## Appendix B — Compliance Cross-Reference

| PCI DSS Req | PCI DSS Obligation | DPDP Equivalent | GDPR Equivalent | Notes |
|---|---|---|---|---|
Map each PCI DSS finding to its DPDP and GDPR equivalents (or "No direct equivalent") with a short note on differences.
