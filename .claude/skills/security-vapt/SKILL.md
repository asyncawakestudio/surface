# Vulnerability Assessment and Penetration Test (VAPT)

Perform a VAPT against a live application instance when the application owner
requests one. This is a black-box / grey-box assessment of the running
application, complementing the white-box AppSec source code review.

Follow OWASP Testing Guide v4.2, PTES, NIST SP 800-115 and MITRE ATT&CK
frameworks.

## Context

- **Standards:** OWASP Testing Guide v4.2, PTES Technical Guidelines,
  NIST SP 800-115 (Technical Guide to Information Security Testing and
  Assessment), MITRE ATT&CK.
- **Scope:** External network and application-layer testing against the
  owner's own infrastructure. Never test third-party services (Cloudflare,
  AWS, Razorpay) unless explicitly authorised.
- **Rules of engagement:** Only test targets the owner has authorised in
  writing. No denial-of-service. No data exfiltration beyond proof of concept.
  No social engineering unless explicitly scoped.

## Step 1 — Pre-engagement (PTES §1–2)

1. Confirm the target URL(s), IP(s) and in-scope domains with the owner.
1. Confirm testing window and rules of engagement.
1. Note the deployment model (VPS, cloud, containers, CDN/WAF).
1. Identify the application stack from public fingerprints.
1. Document any credentials or API keys provided for grey-box testing.

## Step 2 — Reconnaissance (PTES §3)

Passive and active information gathering:

```shell
# DNS enumeration
dig ANY target.example.com 2>/dev/null
dig MX target.example.com 2>/dev/null
dig TXT target.example.com 2>/dev/null

# Subdomain enumeration
subfinder -d target.example.com -silent 2>/dev/null
amass enum -passive -d target.example.com 2>/dev/null

# WHOIS / RDAP
whois target.example.com 2>/dev/null

# Technology fingerprinting
whatweb target.example.com 2>/dev/null
httpx -u https://target.example.com -tech-detect -status-code -title 2>/dev/null

# SSL/TLS analysis
sslscan target.example.com 2>/dev/null
testssl.sh --quiet https://target.example.com 2>/dev/null

# Web archive / JS endpoint discovery
katana -u https://target.example.com -d 3 -jc -silent 2>/dev/null
```

## Step 3 — Scanning and enumeration (PTES §4)

```shell
# Port scanning
nmap -sV -sC -T4 -p- --open target.example.com -oN nmap_full.txt 2>/dev/null

# Web server scanning
nikto -h https://target.example.com -output nikto.txt 2>/dev/null

# Directory and file brute-force
ffuf -u https://target.example.com/FUZZ -w /usr/share/wordlists/dirb/common.txt \
  -mc 200,301,302,403 -o ffuf.json 2>/dev/null

# API endpoint discovery
ffuf -u https://target.example.com/api/v1/FUZZ \
  -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403,405 2>/dev/null

# Known vulnerability scanning
nuclei -u https://target.example.com -severity critical,high,medium \
  -o nuclei.txt 2>/dev/null
```

## Step 4 — Vulnerability assessment (OWASP Testing Guide)

Test each OWASP category against the live application:

### Information gathering (OTG-INFO)

- [ ] Server banner and technology disclosure in HTTP headers.
- [ ] Error page information leakage (stack traces, debug info).
- [ ] Robots.txt, sitemap.xml, .well-known paths.
- [ ] HTTP methods allowed (OPTIONS, TRACE, PUT, DELETE).
- [ ] CORS misconfiguration (wildcard origins, credential leakage).

### Configuration and deployment (OTG-CONFIG)

- [ ] Default credentials on admin panels or services.
- [ ] Unnecessary HTTP methods enabled.
- [ ] Directory listing enabled.
- [ ] Backup or configuration files exposed (.env, .git, .DS_Store).
- [ ] Security headers present and correct (CSP, HSTS, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
- [ ] Cookie flags (Secure, HttpOnly, SameSite).
- [ ] TLS configuration (protocol versions, cipher suites, certificate chain).

### Identity management (OTG-IDENT)

- [ ] User enumeration via signup, login, password reset responses.
- [ ] Username/email format disclosure in error messages.
- [ ] Account lockout policy and behaviour.

### Authentication (OTG-AUTHN)

- [ ] Brute-force protection (rate limiting, account lockout, CAPTCHA).
- [ ] OTP/MFA bypass attempts (replay, race condition, predictable codes).
- [ ] Session token entropy and predictability.
- [ ] Session fixation.
- [ ] Credential stuffing resistance.
- [ ] Password policy enforcement.
- [ ] Authentication bypass via parameter manipulation.

### Authorisation (OTG-AUTHZ)

- [ ] IDOR — access another user's resources by changing IDs.
- [ ] Privilege escalation — regular user accessing admin endpoints.
- [ ] Function-level access control — unauthenticated access to protected
  routes.
- [ ] API key scope bypass.

### Session management (OTG-SESS)

- [ ] Session timeout enforcement.
- [ ] Session invalidation on logout.
- [ ] Concurrent session handling.
- [ ] Session token in URL.
- [ ] CSRF protection on state-changing requests.

### Input validation (OTG-INPVAL)

- [ ] SQL injection (error-based, blind, time-based).
- [ ] NoSQL injection.
- [ ] Command injection.
- [ ] XSS (reflected, stored, DOM-based).
- [ ] Server-Side Template Injection (SSTI).
- [ ] Header injection (Host header, CRLF).
- [ ] File upload validation bypass.
- [ ] XXE (XML External Entity).
- [ ] SSRF (Server-Side Request Forgery).
- [ ] Open redirect.

```shell
# SQL injection testing
sqlmap -u "https://target.example.com/api/v1/endpoint?param=test" \
  --batch --level=3 --risk=2 2>/dev/null

# XSS testing
dalfox url "https://target.example.com/search?q=test" --silence 2>/dev/null
```

### Error handling (OTG-ERR)

- [ ] Verbose error messages in production.
- [ ] Stack traces or internal paths disclosed.
- [ ] Different error responses for valid vs invalid users.

### Cryptography (OTG-CRYPST)

- [ ] Weak TLS versions (SSLv3, TLS 1.0, TLS 1.1).
- [ ] Weak cipher suites.
- [ ] Missing HSTS or short max-age.
- [ ] Mixed content (HTTP resources on HTTPS pages).

### Business logic (OTG-BUSLOGIC)

- [ ] Rate limit bypass (header spoofing, distributed requests).
- [ ] Quota circumvention.
- [ ] Race conditions on critical operations.
- [ ] Price/plan manipulation in payment flows.
- [ ] Workflow bypass (skipping steps in multi-step processes).

### Client-side (OTG-CLIENT)

- [ ] DOM-based XSS.
- [ ] Client-side storage of sensitive data (localStorage, sessionStorage).
- [ ] Sensitive data in URL parameters.
- [ ] Clickjacking (missing X-Frame-Options / CSP frame-ancestors).
- [ ] WebSocket security.

## Step 5 — Exploitation (PTES §5)

For each confirmed vulnerability:

1. Attempt controlled exploitation to prove impact.
1. Document the exact request/response (sanitise sensitive data).
1. Assess the blast radius — what can an attacker reach from here?
1. Chain vulnerabilities where possible to demonstrate real-world impact.
1. Never cause data loss, service disruption or access data beyond proof.

## Step 6 — Document each finding

Use this exact format for every finding:

````markdown
### [VAPT-NNN] Finding Name

**OWASP:** Testing Guide category, e.g. OTG-AUTHN-003 (Testing for Weak Lock
Out Mechanism).

**Observation:** One-line description of what was found on the live target.

**Risk / Impact:** One line on the business or security impact if exploited.

**Severity:** Critical | High | Medium | Low | Informational

**Status:** Open | Fixed (until the next assessment verifies it)

**Steps to reproduce:**
```shell
# Exact commands to reproduce the finding
curl -X POST https://target.example.com/api/v1/endpoint \
  -H "Content-Type: application/json" \
  -d '{"email": "test@example.com", "code": "000000"}'
```

**Evidence:**
```
HTTP/1.1 200 OK
Content-Type: application/json

{"sensitive": "data"}
```

**Recommendation:** One-line fix recommendation.

**References:**
- OWASP: https://owasp.org/www-project-web-security-testing-guide/v42/
- NIST: SP 800-115 section reference
- PTES: section reference

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` — Score: 9.1
(Critical)

**CWE:** CWE-89 (SQL Injection)
**CVE:** CVE-YYYY-NNNNN if one applies, else "N/A — application-specific"
````

## Step 7 — Severity classification

| Severity | CVSS range | Meaning |
|---|---|---|
| Critical | 9.0–10.0 | Immediate exploitation; full compromise |
| High | 7.0–8.9 | Likely exploitation; significant breach |
| Medium | 4.0–6.9 | Requires specific conditions; limited impact |
| Low | 0.1–3.9 | Minor; defense-in-depth |
| Informational | 0.0 | Best practice; no direct exploitability |

## Step 8 — Assemble the report

Write the report with:

1. **Executive summary** — scope, target(s), dates, methodology, rules of
   engagement, finding counts by severity
1. **Reconnaissance summary** — technology stack, exposed services, attack
   surface overview
1. **Findings** — ordered Critical → Informational, each in the format above
1. **Appendix A** — Tools and versions used
1. **Appendix B** — OWASP Testing Guide coverage matrix (which test categories
   were executed, findings per category)
1. **Appendix C** — NIST SP 800-115 and PTES phase mapping
1. **Appendix D** — MITRE ATT&CK technique mapping

## Rules

- Every finding MUST include exact reproduction steps using standard CLI tools.
- Every finding MUST include evidence (request/response, screenshot reference
  or tool output) with sensitive data redacted.
- Every finding MUST have a CVSS vector string and base score.
- Every finding MUST map to a CWE. Include CVE if one applies.
- Group findings by severity, Critical first.
- If a scan tool is unavailable, note it in Appendix A and proceed with other
  tools.
- Never fabricate findings. If a category has no issues, say so in the coverage
  matrix.
- Write the full report into `docs/security-vapt-report.md`. Replace the existing
  report entirely — the file always reflects the current state of the
  application.
- Remove findings that have been fixed since the last assessment. Keep findings
  that persist with their status updated. Add any new findings.
- The report date, scope, tool versions and finding counts must reflect the
  current assessment run.
- Never test third-party infrastructure (Cloudflare, AWS, payment processors)
  unless the owner has provided explicit written authorisation.
- Never perform denial-of-service testing unless explicitly scoped.
- Never exfiltrate real user data — use proof-of-concept with test accounts.
- Cross-reference with the AppSec source code assessment — findings that
  overlap should be linked, not duplicated.
- Include these appendixes at the end of the report:

## Appendix A — Tools and Versions

List every tool used (nmap, nikto, nuclei, ffuf, sqlmap, sslscan, testssl.sh,
dalfox, subfinder, katana, whatweb, manual testing) with version numbers and
what each covered. Note any tools attempted but unavailable.

## Appendix B — OWASP Testing Guide Coverage Matrix

For each OTG test category (OTG-INFO, OTG-CONFIG, OTG-IDENT, OTG-AUTHN,
OTG-AUTHZ, OTG-SESS, OTG-INPVAL, OTG-ERR, OTG-CRYPST, OTG-BUSLOGIC,
OTG-CLIENT), list which tests were executed, findings per category or "None"
with a one-line justification.

## Appendix C — NIST SP 800-115 and PTES Phase Mapping

| Finding | NIST SP 800-115 Phase | PTES Phase |
|---|---|---|
Map each finding to its NIST and PTES phase.

## Appendix D — MITRE ATT&CK Technique Mapping

| Finding | Technique ID | Technique Name | Tactic |
|---|---|---|---|
Map each finding to its MITRE ATT&CK technique and tactic.
