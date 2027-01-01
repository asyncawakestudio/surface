---
name: security-appsec
description: >-
  Run a source code application security assessment using OWASP Top 10, NIST
  SP 800-53, PTES and MITRE CWE/ATT&CK frameworks when the application owner
  requests one.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# Source Code Application Security Assessment

Perform a source code AppSec assessment when the application owner requests one.
Follow the OWASP Top 10 (2025), NIST, PTES and MITRE frameworks. Document every finding in the
format defined in the README under Technology > Design > Security > Source Code
Application Security Assessment Guidelines.

## Step 1 — Scope (PTES §2)

1. Identify the repository root, language(s), framework(s) and entry points.
1. List services, trust boundaries and external integrations.
1. Note the deployment model (containers, serverless, VPS).

## Step 2 — Automated scanning

Run these in the repo root (install any missing tool first):

```shell
# Dependency vulnerabilities
npm audit --json 2>/dev/null
pip audit --format=json 2>/dev/null
trivy fs --severity HIGH,CRITICAL . 2>/dev/null

# Secrets detection
gitleaks detect --source . --report-format json 2>/dev/null

# OWASP static analysis
semgrep --config=auto --config=p/owasp-top-ten --json . 2>/dev/null

# JS/TS security lint
npx eslint --plugin security --ext .js,.ts . 2>/dev/null

# Docker / IaC misconfig
trivy config --severity HIGH,CRITICAL . 2>/dev/null

# Container image scanning
trivy image --severity HIGH,CRITICAL <image-name> 2>/dev/null

# SBOM
syft . -o cyclonedx-json > sbom.json 2>/dev/null
```

## Step 3 — Manual review

Walk through these areas in the source code:

- Input validation and injection (SQL, NoSQL, command, template, header, string
  interpolation in queries even with constants)
- Authentication and session management (OTP handling, session cookies, device
  tokens, API key storage)
- Authorization and access control (IDOR, privilege escalation, function-level
  checks)
- Cryptographic usage (hashing, encryption, key management, randomness)
- Sensitive data exposure (secrets in code/logs/errors/responses)
- Security misconfiguration (defaults, debug mode, CORS, missing headers)
- Dependency vulnerabilities (known CVEs in package.json, lock files)
- API security (rate limiting, mass assignment, BOLA)
- Logging and monitoring gaps
- SSRF and file handling
- Client-side security (XSS, token storage, auth state management, sensitive
  data in URLs)
- Test coverage gaps (auth bypass, edge cases, negative testing)

## Step 4 — Document each finding

Use this exact format for every finding:

```markdown
### [FINDING-ID] Finding Name

**OWASP:** Top 10 category, e.g. A05:2025 Injection

**Observation:** One-line description of what was found in the source code.

**Risk / Impact:** One line on the business or security impact if exploited.

**Severity:** Critical | High | Medium | Low | Informational

**Status:** Open | Fixed (until the next assessment verifies it)

**Steps to reproduce:**
# Standard Linux commands to demonstrate the vulnerability
curl -X POST https://target/api/v1/endpoint \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "code": "000000"}'

**Recommendation:** One-line fix recommendation.

**Patch:**
- old line
+ new line

**References:**
- OWASP: https://owasp.org/Top10/2025/ (the A0X:2025 category page)
- NIST: SP 800-53 control ID (e.g. SI-10, AC-3)
- PTES: section reference

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` — Score: 9.1 (Critical)

**CWE:** CWE-89 (SQL Injection)
**CVE:** CVE-YYYY-NNNNN if one applies, else "N/A — application-specific"
```

## Step 5 — Severity classification

| Severity | CVSS range | Meaning |
|---|---|---|
| Critical | 9.0–10.0 | Immediate exploitation; full compromise |
| High | 7.0–8.9 | Likely exploitation; significant breach |
| Medium | 4.0–6.9 | Requires specific conditions; limited impact |
| Low | 0.1–3.9 | Minor; defense-in-depth |
| Informational | 0.0 | Best practice; no direct exploitability |

## Step 6 — Assemble the report

Write the report as a file with:

1. **Executive summary** — scope, dates, methodology, finding counts by severity
1. **Findings** — ordered Critical → Informational, each in the format above
1. **Appendix A** — Tools and versions used
1. **Appendix B** — OWASP Top 10 coverage matrix (which categories tested,
   findings per category)
1. **Appendix C** — NIST SP 800-53 control mapping for each remediation

## Rules

- Every finding MUST include a small diff patch under **Recommendation** showing
  the minimal code change to fix it.
- Every finding MUST have working reproduction steps using standard CLI tools.
- Every finding MUST have a CVSS vector string and base score.
- Every finding MUST map to a CWE. Include CVE if one applies.
- Group findings by severity, Critical first.
- If a scan tool is unavailable, note it in Appendix A and proceed with other
  tools.
- Never fabricate findings. If a category has no issues, say so in the coverage
  matrix.
- Write the full report into `docs/security-appsec-report.md`. Replace the existing
  report entirely — the file always reflects the current state of the
  application.
- Remove findings that have been fixed since the last assessment. Keep findings
  that persist with their status updated. Add any new findings.
- The report date, scope, tool versions and finding counts must reflect the
  current assessment run.
- Include these appendixes at the end of the report:

## Appendix A — Tools and Versions

List every tool used (manual review, npm audit, grep scan, trivy, semgrep, etc.)
with version numbers and what each covered. Note any tools attempted but
unavailable.

## Appendix B — OWASP Top 10 (2025) Coverage Matrix

For each of the ten OWASP categories (A01–A10), list which findings map to it
or state "None" with a one-line justification.

## Appendix C — NIST SP 800-53 Control Mapping

| Finding | Control | Description |
|---|---|---|
Map each finding to its NIST SP 800-53 rev5 control family.
