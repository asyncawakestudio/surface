# Infrastructure Security Assessment

Audit the deployment infrastructure — containers, cloud instances, CDN/WAF,
networking, secrets management and backup/DR — when the application owner
requests one. This complements the AppSec (source code) and VAPT (live
application) assessments by covering the layer between the code and the
network.

Follow CIS Benchmarks, NIST SP 800-123 / 800-190, AWS Well-Architected
Security Pillar and OWASP Docker Top 10.

## Context

- **Standards:** CIS Docker Benchmark v1.6, CIS Ubuntu Linux Benchmark,
  NIST SP 800-123 (Guide to General Server Security), NIST SP 800-190
  (Application Container Security Guide), AWS Well-Architected Framework
  (Security Pillar), OWASP Docker Top 10.
- **Scope:** Infrastructure the owner controls — containers, VPS instances,
  CDN/WAF configuration, DNS, secrets and backup. Never audit third-party
  platform internals (AWS's own infrastructure, Cloudflare's core systems).
- **Access needed:** SSH access to the instance, Docker CLI, Cloudflare
  dashboard access (or API token), AWS console/CLI access.

## Step 1 — Scope and inventory

1. List all infrastructure components:
   - Cloud provider and instance type (e.g. AWS Lightsail Ubuntu)
   - Container runtime and orchestration (e.g. Docker Compose)
   - Reverse proxy / web server (e.g. Caddy)
   - CDN / WAF (e.g. Cloudflare)
   - DNS provider (e.g. Cloudflare DNS)
   - Database (e.g. PostgreSQL in Docker)
   - Cache (e.g. Redis in Docker)
   - Email service (e.g. Amazon SES)
   - Backup solution
   - CI/CD pipeline (e.g. GitHub Actions)
1. Document the network topology — what talks to what, which ports, which
   direction.
1. Identify trust boundaries — public internet, CDN edge, reverse proxy,
   application containers, database, cache.

## Step 2 — Container security (CIS Docker Benchmark / NIST SP 800-190)

### Host configuration

- [ ] Docker host OS is up to date with security patches.
- [ ] Docker daemon version is current and supported.
- [ ] Docker daemon is not exposed on a network socket (no `-H tcp://`).
- [ ] Docker daemon uses a non-root user namespace remapping (`userns-remap`).
- [ ] Audit logging is enabled for Docker daemon (`auditd` rules).

### Daemon configuration

- [ ] Default `ulimits` are configured to prevent resource exhaustion.
- [ ] Live restore is enabled (`--live-restore`).
- [ ] Userland proxy is disabled (`--userland-proxy=false`) where possible.
- [ ] `no-new-privileges` is set as default security option.
- [ ] Docker content trust is enabled (`DOCKER_CONTENT_TRUST=1`) for image
  verification.

### Container runtime

- [ ] Containers do not run as root — `USER` directive in Dockerfile or
  `user:` in Compose.
- [ ] Containers use read-only root filesystems where possible
  (`read_only: true`).
- [ ] Containers drop all capabilities and add only what is needed
  (`cap_drop: ALL`, `cap_add:` specific).
- [ ] No container runs with `--privileged`.
- [ ] No container mounts the Docker socket (`/var/run/docker.sock`).
- [ ] Container restart policies are set (`restart: unless-stopped` or
  `on-failure` with `max_retries`).
- [ ] Memory and CPU limits are set for each container.
- [ ] Health checks are defined for each service.
- [ ] `no-new-privileges` security option is set per container.
- [ ] PIDs limit is set to prevent fork bombs (`pids_limit`).

### Docker Compose / networking

- [ ] Only the reverse proxy publishes ports to the host — no database, cache
  or internal service ports are published.
- [ ] Containers communicate over internal Docker networks, not the host
  network.
- [ ] The default bridge network is not used — custom networks are defined.
- [ ] Inter-container communication is restricted to only necessary paths.
- [ ] No container uses `network_mode: host`.

### Images

- [ ] Base images are minimal (Alpine, distroless, slim variants).
- [ ] Base images are pinned to specific digests or version tags, not `latest`.
- [ ] Multi-stage builds are used to exclude build tools from production
  images.
- [ ] No secrets are baked into images (no `COPY .env`, no hardcoded
  credentials in `ENV`).
- [ ] Images are scanned for vulnerabilities (`trivy image`, `grype`).
- [ ] `.dockerignore` excludes `.env`, `.git`, `node_modules`, secrets.

### Volumes and storage

- [ ] Sensitive data volumes are not world-readable.
- [ ] Database data volumes use named volumes, not bind mounts to sensitive
  host paths.
- [ ] Temporary filesystems (`tmpfs`) are used for ephemeral data where
  appropriate.
- [ ] Volume permissions are explicitly set.

```shell
# CIS Docker Benchmark automated check
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \
  -v /etc:/etc:ro -v /lib/systemd/system:/lib/systemd/system:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security 2>/dev/null

# Image vulnerability scanning
trivy image --severity HIGH,CRITICAL <image-name> 2>/dev/null

# Check running container security posture
docker inspect --format '{{.HostConfig.Privileged}}' <container> 2>/dev/null
docker inspect --format '{{.Config.User}}' <container> 2>/dev/null
docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' <container> 2>/dev/null
docker inspect --format '{{json .HostConfig.CapDrop}}' <container> 2>/dev/null
```

## Step 3 — Cloud instance security (CIS Ubuntu / NIST SP 800-123)

### OS hardening

- [ ] OS is up to date — `apt update && apt list --upgradable`.
- [ ] Automatic security updates are enabled (`unattended-upgrades`).
- [ ] Unnecessary packages and services are removed.
- [ ] System time is synchronised (NTP/chrony).
- [ ] File system permissions are restrictive (no world-writable directories
  outside `/tmp`).

### SSH configuration

- [ ] Root login is disabled (`PermitRootLogin no`).
- [ ] Password authentication is disabled (`PasswordAuthentication no`) — key
  only.
- [ ] SSH port is non-default or rate-limited (optional but recommended).
- [ ] SSH keys use Ed25519 or RSA 4096-bit minimum.
- [ ] `AllowUsers` or `AllowGroups` restricts SSH access to specific accounts.
- [ ] SSH idle timeout is configured (`ClientAliveInterval`,
  `ClientAliveCountMax`).
- [ ] SSH agent forwarding is disabled unless needed.

### Firewall

- [ ] Host firewall is enabled (iptables, nftables, ufw or cloud firewall).
- [ ] Default policy is deny-all inbound, allow-all outbound.
- [ ] Only necessary ports are open (typically 80, 443 for web; SSH on a
  restricted source IP).
- [ ] Cloud provider firewall rules match host firewall rules.
- [ ] Database and cache ports are NOT accessible from the public internet.

### User and access management

- [ ] No services run as root unless absolutely required.
- [ ] Service accounts have minimal permissions.
- [ ] sudo access is restricted and logged.
- [ ] Login banners are configured (`/etc/issue`, `/etc/issue.net`).
- [ ] Failed login attempts are monitored (`fail2ban` or equivalent).

### Logging and auditing

- [ ] System logs are enabled and rotated (`rsyslog`, `journald`).
- [ ] Auth logs capture login attempts (`/var/log/auth.log`).
- [ ] Audit daemon is configured for security-relevant events (`auditd`).
- [ ] Logs are shipped to a centralised location (or at minimum, persist across
  reboots).

```shell
# OS update status
apt list --upgradable 2>/dev/null | head -20

# SSH config audit
grep -E '^(PermitRootLogin|PasswordAuthentication|AllowUsers|AllowGroups)' \
  /etc/ssh/sshd_config 2>/dev/null

# Firewall rules
ufw status verbose 2>/dev/null || iptables -L -n 2>/dev/null

# Running services
systemctl list-units --type=service --state=running 2>/dev/null

# World-writable files (excluding /proc, /sys, /tmp)
find / -xdev -type f -perm -0002 -not -path '/proc/*' -not -path '/sys/*' \
  2>/dev/null | head -20

# Check unattended-upgrades
dpkg -l unattended-upgrades 2>/dev/null
cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null
```

## Step 4 — CDN / WAF configuration (Cloudflare)

### SSL/TLS

- [ ] SSL/TLS mode is Full (Strict) — not Flexible or Off.
- [ ] Minimum TLS version is 1.2.
- [ ] TLS 1.3 is enabled.
- [ ] Automatic HTTPS Rewrites is enabled.
- [ ] Always Use HTTPS is enabled.
- [ ] HSTS is enabled with `includeSubDomains` and reasonable `max-age`
  (6+ months).
- [ ] Origin certificate is valid and not expired.
- [ ] Authenticated Origin Pulls are enabled (mTLS between Cloudflare and
  origin).

### WAF and security

- [ ] Cloudflare WAF is enabled (Managed Rules or custom rulesets).
- [ ] OWASP Core Rule Set is enabled (if available on the plan).
- [ ] Rate limiting rules are configured for login, signup and API endpoints.
- [ ] Bot Fight Mode or Super Bot Fight Mode is enabled.
- [ ] Browser Integrity Check is enabled.
- [ ] Hotlink Protection is enabled (if serving images/assets).
- [ ] Email Address Obfuscation is enabled.
- [ ] Security Level is set appropriately (Medium or High).

### DDoS protection

- [ ] DDoS protection is active (enabled by default on all plans).
- [ ] Under Attack Mode is NOT permanently enabled (only during active
  attacks).
- [ ] Challenge Passage time is reasonable (default 30 minutes).

### DNS

- [ ] All A/AAAA records for the application are proxied (orange cloud).
- [ ] MX, SPF, DKIM, DMARC records are NOT proxied (grey cloud) — mail records
  must not be proxied.
- [ ] DNSSEC is enabled.
- [ ] No internal/private IPs are exposed in DNS records.
- [ ] CAA records restrict which CAs can issue certificates for the domain.

### Page Rules and caching

- [ ] Sensitive paths (login, signup, API, admin) are excluded from caching.
- [ ] Cache-Control headers on the origin are correct for static vs dynamic
  content.
- [ ] No sensitive data is cached at the CDN edge.

```shell
# Check Cloudflare settings via API (requires API token)
# SSL/TLS mode
curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/settings/ssl" \
  2>/dev/null | jq '.result.value'

# Minimum TLS version
curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/settings/min_tls_version" \
  2>/dev/null | jq '.result.value'

# WAF status
curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/settings/waf" \
  2>/dev/null | jq '.result.value'

# Security level
curl -s -H "Authorization: Bearer $CF_API_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/settings/security_level" \
  2>/dev/null | jq '.result.value'
```

## Step 5 — Secrets management

- [ ] No secrets are hardcoded in source code (checked via AppSec, confirmed
  here).
- [ ] `.env` files are in `.gitignore` and `.dockerignore`.
- [ ] `.env.production.example` contains no real values — only placeholders.
- [ ] Secrets are injected via environment variables, not config files baked
  into images.
- [ ] Secret values have sufficient entropy (API keys, session secrets, HMAC
  keys — minimum 256-bit / 32 bytes).
- [ ] Secret rotation procedure is documented — which secrets, how often, what
  breaks.
- [ ] Database credentials are unique per environment (dev/staging/prod).
- [ ] API keys and tokens have minimum necessary scope.
- [ ] Expired or revoked credentials are cleaned up.
- [ ] No secrets appear in CI/CD logs, error messages or application logs.

```shell
# Search for secrets in repo
gitleaks detect --source . --report-format json 2>/dev/null

# Check .gitignore and .dockerignore
grep -E '\.env' .gitignore 2>/dev/null
grep -E '\.env' .dockerignore 2>/dev/null

# Check if .env files are tracked
git ls-files --cached | grep -i '\.env' 2>/dev/null

# Check example env for real values
grep -v '^#' devops/.env.production.example 2>/dev/null | grep -v '^$' | \
  grep -v '=$' | grep -v '=your_' | grep -v '=change_' 2>/dev/null
```

## Step 6 — Backup and disaster recovery

- [ ] Database backups are automated and scheduled.
- [ ] Backups are encrypted at rest.
- [ ] Backups are stored in a separate location from the primary data
  (different volume, region or provider).
- [ ] Backup retention policy is defined (how many, how long).
- [ ] Backup restore has been tested — documented procedure with last test
  date.
- [ ] Recovery Time Objective (RTO) is defined.
- [ ] Recovery Point Objective (RPO) is defined.
- [ ] Disaster recovery plan is documented — what to do if the instance is
  lost.
- [ ] Application can be redeployed from scratch using only the repo and
  backups.
- [ ] SSL certificates and DNS can be reconfigured within the RTO window.

```shell
# Check backup container/schedule
docker ps -a --filter "name=backup" --format '{{.Names}} {{.Status}}' \
  2>/dev/null

# Check backup volume
docker volume ls 2>/dev/null | grep backup

# Check cron jobs for backups
crontab -l 2>/dev/null | grep -i backup
```

## Step 7 — Email service security (Amazon SES)

- [ ] SES is in production mode (not sandbox) or sandbox limitations are
  documented.
- [ ] Sending identity is verified (domain or email).
- [ ] SPF record is published and correct for the sending domain.
- [ ] DKIM is enabled with 2048-bit keys.
- [ ] DMARC policy is published (`p=quarantine` or `p=reject`).
- [ ] SMTP credentials are dedicated IAM user with minimal permissions
  (only `ses:SendRawEmail`).
- [ ] SMTP connection uses TLS (port 465 with implicit TLS or port 587 with
  STARTTLS).
- [ ] Bounce and complaint handling is configured (SNS notifications or
  SES event destinations).
- [ ] Sending rate is within SES limits and monitored.

```shell
# Check DNS records for email authentication
dig TXT asyncawake.studio 2>/dev/null | grep -i spf
dig TXT _dmarc.asyncawake.studio 2>/dev/null
dig CNAME *._domainkey.asyncawake.studio 2>/dev/null
```

## Step 8 — CI/CD pipeline security

- [ ] CI/CD secrets are stored in the platform's secret manager (GitHub
  Secrets), not in workflow files.
- [ ] Workflow files do not echo or log secrets.
- [ ] Third-party Actions are pinned to specific commit SHAs, not tags.
- [ ] `GITHUB_TOKEN` permissions are scoped to minimum needed.
- [ ] Branch protection rules enforce required reviews and status checks.
- [ ] No self-hosted runners with elevated privileges (or if used, they are
  hardened).
- [ ] Dependency updates are automated (Dependabot, Renovate).

```shell
# Check GitHub Actions pinning
grep -r 'uses:' .github/workflows/ 2>/dev/null | grep -v '@[a-f0-9]\{40\}'

# Check for secret references in workflows
grep -r '\${{' .github/workflows/ 2>/dev/null | grep -i secret
```

## Step 9 — Document each finding

Use this exact format for every finding:

````markdown
### [INFRA-NNN] Finding Name

**Benchmark:** CIS Docker Benchmark X.Y / CIS Ubuntu X.Y / NIST SP 800-123
§X / NIST SP 800-190 §X / AWS Well-Architected SEC-X / Cloudflare best
practice.

**Observation:** One-line description of what was found in the infrastructure.

**Risk / Impact:** One line on the security impact if exploited or left
unaddressed.

**Severity:** Critical | High | Medium | Low | Informational

**Status:** Open | Fixed (until the next assessment verifies it)

**Steps to reproduce:**
```shell
# Exact commands to verify the finding
docker inspect --format '{{.HostConfig.Privileged}}' container_name
```

**Evidence:**
```
true
```

**Recommendation:** One-line fix recommendation.

**Patch:** (if the fix is a config change)
```diff
- old line
+ new line
```

**References:**
- CIS: Benchmark section reference
- NIST: SP 800-123/190 section reference

**CWE:** CWE-XXX if applicable, else "N/A — configuration issue"
````

## Step 10 — Severity classification

| Severity | Meaning |
|---|---|
| Critical | Direct path to compromise; immediate exploitation possible |
| High | Significant weakness; likely exploited with moderate effort |
| Medium | Requires specific conditions; limited blast radius |
| Low | Defense-in-depth; minor hardening improvement |
| Informational | Best practice; no direct exploitability |

## Step 11 — Assemble the report

Write the report with:

1. **Executive summary** — scope, components audited, dates, methodology,
   finding counts by severity
1. **Infrastructure inventory** — table from Step 1
1. **Findings** — ordered Critical → Informational, each in the format above
1. **Appendix A** — Tools and versions used
1. **Appendix B** — CIS Benchmark coverage matrix (which checks were executed,
   findings per section)
1. **Appendix C** — NIST SP 800-123 / 800-190 mapping
1. **Appendix D** — Cross-reference with AppSec and VAPT findings

## Rules

- Audit ALL infrastructure components — Docker, Compose, Dockerfiles, host OS,
  cloud firewall, CDN/WAF, DNS, email service, CI/CD pipeline, secrets and
  backups.
- Every finding MUST include exact commands to verify the issue.
- Every finding MUST include evidence (command output, config snippet or API
  response).
- Every finding MUST reference the specific benchmark or standard section.
- Every finding MUST include a patch (diff) where the fix is a config change.
- Group findings by severity, Critical first.
- If a tool or API is unavailable, note it in Appendix A and proceed with
  manual checks.
- Never fabricate findings. If a category has no issues, say so in the coverage
  matrix.
- Write the full report into `docs/security-infra-report.md`. Replace the
  existing report entirely — the file always reflects the current state of the
  infrastructure.
- Remove findings that have been fixed since the last assessment. Keep findings
  that persist with their status updated. Add any new findings.
- Never access or test third-party platform internals (AWS's own
  infrastructure, Cloudflare's core systems, Razorpay's backend).
- Cross-reference with the AppSec and VAPT assessments — findings that overlap
  should be linked, not duplicated.

## Appendix A — Tools and Versions

List every tool used (docker-bench-security, trivy, lynis, nmap, curl,
dig, manual inspection) with version numbers and what each covered. Note any
tools attempted but unavailable.

## Appendix B — CIS Benchmark Coverage Matrix

For each CIS section audited (Docker host config, daemon config, container
runtime, images, networking; Ubuntu OS, SSH, firewall, users, logging), list
which checks were executed and findings per section or "None" with a one-line
justification.

## Appendix C — NIST SP 800-123 / 800-190 Mapping

| Finding | NIST SP 800-123 Section | NIST SP 800-190 Section |
|---|---|---|
Map each finding to its NIST section.

## Appendix D — Cross-Reference with AppSec and VAPT

| Finding | AppSec Finding | VAPT Finding | Notes |
|---|---|---|---|
Map each finding to related AppSec or VAPT findings, or "None" if
infrastructure-only.
