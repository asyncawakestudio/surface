---
name: ux-assessment
description: >-
  Assess the client UI for usability against Nielsen's 10 heuristics,
  ISO 9241-110:2020 interaction principles and ISO 9241-210:2019
  human-centred design. Run when the application owner requests a UX or
  usability assessment, before launch, or after major UI changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# UI/UX Usability Assessment

Assess how well Surface's web app lets people do what they came to do: find
out what it is, sign up, check addresses, get an API key, watch usage, pay
and manage their account. This is a heuristic expert review, not a user
study: say so in the report, and never present findings as measured user
behaviour.

## Context

- **Nielsen's 10 usability heuristics** (Jakob Nielsen, 1994; wording
  updated 2020): the checklist each screen is walked against.
- **ISO 9241-110:2020** (Ergonomics of human-system interaction, part 110:
  interaction principles): seven principles for the dialogue between user
  and system.
- **ISO 9241-210:2019** (part 210: human-centred design for interactive
  systems): six principles for the process. Assessed against the repo, docs
  and design decisions, not individual screens.
- **Out of scope:** accessibility (the `compliance-wcag` skill), security
  (`appsec`), visual brand taste. A finding that is also an accessibility
  failure is cross-referenced to the WCAG report, not duplicated.
- **Audience:** developers integrating the API (most paid users), small
  business owners adding a check to a sign-up form, and Surface admins.

## Step 1 — Scope and users

1. Read the README (Product, Design, Pricing) and `client/src` routes to
   list every screen and flow.
1. Write down the user groups and their main tasks, for example:
   - Evaluator: understand what Surface does and what it costs, try a check.
   - New user: sign up, verify the code, run a first check, create a key.
   - Integrator: read the docs, call `/email/check`, handle errors and
     limits (`RATE_LIMITED`, `QUOTA_EXCEEDED`, `UPGRADE_REQUIRED`).
   - Paying customer: upgrade, change plan or card, download invoices and
     credit notes, recover from a failed renewal, cancel.
   - Admin: review disputes, abuse flags and analytics.
1. Note the context of use: devices (phone, tablet, desktop), light and dark
   mode, and that most traffic arrives from search or the docs.

## Step 2 — Walk the flows

Run the client and walk every flow end to end; don't review screens from the
code alone.

```shell
# The whole stack locally (see devops/README.md), or the server and client in dev mode
docker compose up -d --build
# or: (cd server && npm run dev) & (cd client && npm run dev)

# Screenshots at phone, tablet and desktop widths; repeat with the OS in dark mode
for w in 375 768 1280; do
  google-chrome --headless=new --no-sandbox --window-size=$w,900 \
    --screenshot=/tmp/ux-$w.png http://localhost:8080/<route>
done
```

States that are hard to reach for real (a halted subscription, quota used
up, a lost chargeback) can be set up in the database, or shown in a
throwaway Vite page that renders the screen with a mocked `api`; delete it
afterwards.

Flows to walk, each at 375, 768 and 1280 px wide, in light and dark mode:

- Landing → pricing → sign-up → code entry → dashboard.
- Sign-in, wrong code, expired code, locked address, trusted browser.
- Email check: valid, disposable, invalid input, rate limited, quota used up.
- Usage page and meter at 0%, 80%, 100%, and with an unpaid renewal.
- Settings: API keys (create, limit, revoke), signed-in devices, alerts.
- Billing: upgrade, plan change, currency toggle, update card, failed
  renewal banner, cancel, invoices and credit notes.
- Payment success and failure pages.
- Deactivation, reactivation and delete links.
- Docs page: from landing to a first successful API call.
- Admin: disputes, abuse flags, analytics.
- Empty states, loading states, errors, and the 404 page.

Record for each step what the user sees, what they must do next, and
anything that slowed you down or could mislead them. Screenshots of every
finding go in `docs/ux-report/` and are linked from the finding.

## Step 3 — Heuristic review

Walk each flow against every heuristic below.

### Nielsen's 10 heuristics

| # | Heuristic | Look for |
|---|---|---|
| H1 | Visibility of system status | Loading, saving, checking feedback; usage and plan state; renewal status |
| H2 | Match between system and the real world | Plain words, not internal names (`halted`, `origin`); familiar units and dates |
| H3 | User control and freedom | Cancel, undo, back; leaving a flow without losing work |
| H4 | Consistency and standards | Same words, buttons and layout for the same action across screens |
| H5 | Error prevention | Confirmation for destructive actions; constraints before submit |
| H6 | Recognition rather than recall | Options visible; no need to remember keys, codes or limits from elsewhere |
| H7 | Flexibility and efficiency of use | Shortcuts for repeat users; copy buttons; sensible defaults |
| H8 | Aesthetic and minimalist design | Only what the task needs; clear hierarchy |
| H9 | Help users recognise, diagnose and recover from errors | Error says what happened and what to do, in plain words |
| H10 | Help and documentation | Docs findable from where the question arises; examples that run |

### ISO 9241-110:2020 interaction principles

| # | Principle | Look for |
|---|---|---|
| P1 | Suitability for the user's tasks | Steps and data the task needs, nothing more |
| P2 | Self-descriptiveness | Where am I, what can I do, what happens next |
| P3 | Conformity with user expectations | Behaves like comparable products and the user's mental model |
| P4 | Learnability | First use succeeds without docs; patterns reused |
| P5 | Controllability | User sets pace and order; can interrupt and resume |
| P6 | Use error robustness | Errors prevented, tolerated, easy to correct |
| P7 | User engagement | Trustworthy, motivating, no dark patterns |

### ISO 9241-210:2019 human-centred design (process)

Assess once for the whole product, from the README, roadmap, PR history and
any research notes. Mark each Met, Partial or Not met with evidence:

| # | Principle |
|---|---|
| D1 | Design is based on an explicit understanding of users, tasks and environments |
| D2 | Users are involved throughout design and development |
| D3 | Design is driven and refined by user-centred evaluation |
| D4 | The process is iterative |
| D5 | Design addresses the whole user experience |
| D6 | The design team includes multidisciplinary skills and perspectives |

## Step 4 — Document each finding

Use this exact format for every finding:

```markdown
### [UX-NNN] Finding Name

**Heuristic:** H9 Help users recognise, diagnose and recover from errors
**ISO 9241-110:** P6 Use error robustness

**Where:** Screen and route, e.g. Settings › Billing (`/settings#billing`),
at 375 px, dark mode.

**Observation:** One line on what happens today.

**Impact:** One line on who it affects and how: failed task, delay, wrong
decision, lost trust.

**Severity:** 4 Catastrophe | 3 Major | 2 Minor | 1 Cosmetic

**Status:** Open | Fixed (until the next assessment verifies it)

**Steps to reproduce:**
1. Sign in as a Free account.
2. Open Settings › Billing.
3. ...

**Evidence:** ![UX-NNN](ux-report/ux-nnn.png)

**Recommendation:** One line on the change.

**Patch:**
- old line
+ new line

**Cross-reference:** WCAG-NNN or MV-NNN if the same issue appears there.
```

## Step 5 — Severity classification

Nielsen's severity scale, judged on frequency, impact and persistence
together:

| Severity | Meaning |
|---|---|
| 4 Catastrophe | Users can't complete a main task (sign up, check, pay); fix before launch |
| 3 Major | Users complete it with real difficulty or a wrong result; fix soon |
| 2 Minor | Slows users down or confuses them briefly; fix when convenient |
| 1 Cosmetic | Polish; fix if time allows |

A severity 0 ("not a usability problem") is never written up.

## Step 6 — Assemble the report

Write the report as `docs/ux-assessment-report.md` with:

1. **Summary** — scope, date, method (heuristic expert review, how many
   reviewers), devices and modes covered, finding counts by severity.
1. **Users and tasks** — the list from Step 1.
1. **Findings** — ordered 4 → 1, each in the format above.
1. **ISO 9241-210 process assessment** — the table from Step 3, with
   evidence and a recommendation for each Partial or Not met.
1. **Appendix A** — Tools and versions.
1. **Appendix B** — Heuristic coverage matrix.
1. **Appendix C** — Flow coverage.

## Rules

- Every finding MUST name at least one Nielsen heuristic; add the ISO
  9241-110 principle where one applies.
- Every finding MUST have reproduction steps a developer can follow, and a
  screenshot.
- Every finding MUST include a minimal diff patch when the fix is a code or
  copy change. For a larger redesign, describe it and leave the patch out.
- Never fabricate findings or user behaviour. If a heuristic has no issues
  on a flow, mark it "Pass" in the matrix.
- Judge copy against the product's voice: short, plain, active sentences;
  name things the way users do, not the way the code does.
- Test phone, tablet and desktop widths, and light and dark mode.
- Accessibility issues go to the WCAG report; link them, don't duplicate.
- Replace `docs/ux-assessment-report.md` entirely on each run: remove fixed findings,
  keep persisting ones with their status updated, add new ones. The date,
  scope, tool versions and counts reflect the current run.
- Include these appendixes at the end of the report:

## Appendix A — Tools and Versions

List every tool used (Chrome headless, Vite, browser devtools device modes,
manual walkthrough) with versions and what each covered. Note any tools
attempted but unavailable.

## Appendix B — Heuristic Coverage Matrix

| Flow | H1 | H2 | H3 | H4 | H5 | H6 | H7 | H8 | H9 | H10 |
|---|---|---|---|---|---|---|---|---|---|---|

Pass, or the finding IDs, for each flow and heuristic; N/A where a
heuristic doesn't apply.

## Appendix C — Flow Coverage

| Flow | 375 px | 768 px | 1280 px | Light | Dark | Findings |
|---|---|---|---|---|---|---|

One row per flow from Step 2, ticking what was walked.
