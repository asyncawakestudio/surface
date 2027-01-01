---
name: compliance-wcag
description: >-
  Audit the codebase and client UI for WCAG 2.2 accessibility compliance.
  Run when the application owner requests an accessibility assessment, before
  launch, or after major UI changes.
tool_calls: [Bash, Read, Write, Edit, Agent]
---

# WCAG 2.2 Accessibility Compliance Assessment

Audit the application against the Web Content Accessibility Guidelines (WCAG)
2.2 at conformance level AA. WCAG applies to all web content and is referenced
by disability discrimination laws worldwide (ADA, EAA, Section 508, RPwD Act).

## Context

- **Standard:** WCAG 2.2 (W3C Recommendation, October 2023).
- **Conformance levels:** A (minimum), AA (standard target), AAA (enhanced).
  This assessment targets AA.
- **Principles:** Perceivable, Operable, Understandable, Robust (POUR).
- **Legal exposure:** ADA Title III lawsuits (US), European Accessibility Act
  (EU, June 2025), Section 508 (US federal), RPwD Act 2016 (India).
- **Audience:** Users with visual, auditory, motor, cognitive and neurological
  disabilities; users of assistive technology (screen readers, switch devices,
  voice control).

## Step 1 — Scope

1. Identify all client-side entry points: pages, routes, modals, forms,
   interactive components.
1. List the UI framework and component library in use (React, Tailwind, etc.).
1. Note any third-party widgets (payment forms, CAPTCHAs, chat widgets).
1. Identify the target browsers and assistive technologies.

## Step 2 — Automated scanning

Run these in the repo root (install any missing tool first):

```shell
# axe-core static analysis on built HTML
npx @axe-core/cli http://localhost:3000 --tags wcag2a,wcag2aa,wcag22aa 2>/dev/null

# eslint accessibility plugin for React/JSX
npx eslint --plugin jsx-a11y --ext .jsx,.tsx client/src/ 2>/dev/null

# Pa11y automated accessibility testing
npx pa11y http://localhost:3000 --standard WCAG2AA 2>/dev/null

# Lighthouse accessibility audit
npx lighthouse http://localhost:3000 --only-categories=accessibility --output=json 2>/dev/null
```

## Step 3 — Manual review

Walk through each WCAG 2.2 principle in the source code and rendered UI:

### Principle 1 — Perceivable

- [ ] **1.1.1 Non-text Content (A)** — All images, icons and decorative elements
  have appropriate `alt` text or `aria-hidden="true"`.
- [ ] **1.2.1 Audio/Video Alternatives (A)** — Pre-recorded media has captions
  or transcripts.
- [ ] **1.3.1 Info and Relationships (A)** — Semantic HTML used: headings
  (`h1`–`h6`), lists (`ul`/`ol`), tables with `th`/`scope`, form labels
  associated with inputs (`<label for>`/`aria-labelledby`).
- [ ] **1.3.2 Meaningful Sequence (A)** — DOM order matches visual order; CSS
  does not reorder content in a way that breaks screen reader flow.
- [ ] **1.3.3 Sensory Characteristics (A)** — Instructions do not rely solely on
  shape, colour, size or position ("click the red button").
- [ ] **1.3.4 Orientation (AA)** — Content not locked to portrait or landscape.
- [ ] **1.3.5 Identify Input Purpose (AA)** — Form inputs have `autocomplete`
  attributes where applicable (name, email, password, address).
- [ ] **1.4.1 Use of Colour (A)** — Colour is not the only means of conveying
  information (errors, status, links).
- [ ] **1.4.2 Audio Control (A)** — Any auto-playing audio can be paused or
  stopped.
- [ ] **1.4.3 Contrast (Minimum) (AA)** — Text contrast ratio at least 4.5:1
  for normal text, 3:1 for large text. Check both light and dark mode.
- [ ] **1.4.4 Resize Text (AA)** — Text can be resized up to 200% without loss
  of content or functionality.
- [ ] **1.4.5 Images of Text (AA)** — Text is not embedded in images (logos
  excepted).
- [ ] **1.4.10 Reflow (AA)** — Content reflows at 320px width without
  horizontal scrolling.
- [ ] **1.4.11 Non-text Contrast (AA)** — UI components and graphical objects
  have at least 3:1 contrast ratio.
- [ ] **1.4.12 Text Spacing (AA)** — No loss of content when line height is
  1.5×, paragraph spacing 2×, letter spacing 0.12em, word spacing 0.16em.
- [ ] **1.4.13 Content on Hover or Focus (AA)** — Tooltips/popovers are
  dismissable, hoverable and persistent.

### Principle 2 — Operable

- [ ] **2.1.1 Keyboard (A)** — All functionality is operable via keyboard alone.
  No keyboard traps.
- [ ] **2.1.2 No Keyboard Trap (A)** — Focus can always be moved away from any
  component.
- [ ] **2.1.4 Character Key Shortcuts (A)** — Single-character shortcuts can be
  remapped or disabled.
- [ ] **2.2.1 Timing Adjustable (A)** — Time limits (OTP expiry, session
  timeout) can be extended or warned about.
- [ ] **2.2.2 Pause, Stop, Hide (A)** — Moving, blinking or auto-updating
  content can be paused.
- [ ] **2.3.1 Three Flashes (A)** — No content flashes more than three times
  per second.
- [ ] **2.4.1 Bypass Blocks (A)** — Skip-to-content link present.
- [ ] **2.4.2 Page Titled (A)** — Each page has a descriptive `<title>`.
- [ ] **2.4.3 Focus Order (A)** — Tab order follows a logical reading sequence.
- [ ] **2.4.4 Link Purpose (In Context) (A)** — Link text describes its
  destination (no "click here").
- [ ] **2.4.5 Multiple Ways (AA)** — More than one way to locate a page (nav,
  search, sitemap).
- [ ] **2.4.6 Headings and Labels (AA)** — Headings and labels describe their
  topic or purpose.
- [ ] **2.4.7 Focus Visible (AA)** — Keyboard focus indicator is visible on all
  interactive elements.
- [ ] **2.4.11 Focus Not Obscured (Minimum) (AA)** — Focused element is not
  entirely hidden by sticky headers/footers/modals.
- [ ] **2.5.1 Pointer Gestures (A)** — Multi-point or path-based gestures have
  single-pointer alternatives.
- [ ] **2.5.2 Pointer Cancellation (A)** — Actions fire on up-event, not
  down-event; can be aborted.
- [ ] **2.5.3 Label in Name (A)** — Visible label text is included in the
  accessible name.
- [ ] **2.5.4 Motion Actuation (A)** — Motion-triggered functions can be
  disabled and have UI alternatives.
- [ ] **2.5.7 Dragging Movements (AA)** — Drag operations have single-pointer
  alternatives.
- [ ] **2.5.8 Target Size (Minimum) (AA)** — Interactive targets are at least
  24×24 CSS pixels.

### Principle 3 — Understandable

- [ ] **3.1.1 Language of Page (A)** — `<html lang="en">` (or appropriate
  language) is set.
- [ ] **3.1.2 Language of Parts (AA)** — Sections in a different language are
  marked with `lang`.
- [ ] **3.2.1 On Focus (A)** — Focus does not trigger unexpected context changes.
- [ ] **3.2.2 On Input (A)** — Changing a form input does not auto-submit or
  navigate without warning.
- [ ] **3.2.3 Consistent Navigation (AA)** — Navigation is in the same relative
  order across pages.
- [ ] **3.2.4 Consistent Identification (AA)** — Components with the same
  function have the same label.
- [ ] **3.2.6 Consistent Help (A)** — Help mechanisms appear in the same
  relative location across pages.
- [ ] **3.3.1 Error Identification (A)** — Errors are identified in text, not
  just colour.
- [ ] **3.3.2 Labels or Instructions (A)** — Required fields and expected
  format are indicated before submission.
- [ ] **3.3.3 Error Suggestion (AA)** — Error messages suggest how to fix the
  input.
- [ ] **3.3.4 Error Prevention (Legal, Financial, Data) (AA)** — Submissions
  that cause legal/financial commitments are reversible, verified or confirmed.
- [ ] **3.3.7 Redundant Entry (A)** — Previously entered information is
  auto-populated or selectable.
- [ ] **3.3.8 Accessible Authentication (Minimum) (AA)** — Authentication does
  not require cognitive function tests unless alternatives exist.

### Principle 4 — Robust

- [ ] **4.1.2 Name, Role, Value (A)** — Custom components expose name, role and
  state via ARIA (or use native HTML elements).
- [ ] **4.1.3 Status Messages (AA)** — Status messages (success, error, loading)
  use `role="status"`, `role="alert"` or `aria-live` regions so screen readers
  announce them without focus change.

## Step 4 — Document each finding

Use this exact format for every finding:

````markdown
### [WCAG-NNN] Finding Name

**Criterion:** WCAG 2.2, X.Y.Z Level A/AA (criterion name).

**Principle:** Perceivable | Operable | Understandable | Robust

**Observation:** One-line description of what was found in the source code or
rendered UI.

**Risk / Impact:** One line on the user impact — which disability group is
affected and how.

**Severity:** Critical | High | Medium | Low | Informational

**Status:** Open | Fixed (until the next assessment verifies it)

**Steps to reproduce:**
1. Navigate to [page/route].
2. [Action that demonstrates the issue].
3. [What assistive technology reports or what the user experiences].

**Recommendation:** One-line fix recommendation.

**Patch:**
```diff
- old line
+ new line
```

**References:**
- WCAG: https://www.w3.org/WAI/WCAG22/Understanding/[criterion-slug]
- Technique: https://www.w3.org/WAI/WCAG22/Techniques/[technique-id]
````

## Step 5 — Severity classification

| Severity | Meaning |
|---|---|
| Critical | Blocks access entirely for a disability group; legal exposure |
| High | Major barrier; workaround exists but is unreasonable |
| Medium | Barrier under specific conditions; degrades experience |
| Low | Minor friction; best practice improvement |
| Informational | Enhancement; no direct barrier |

## Step 6 — Assemble the report

Write the report with:

1. **Executive summary** — scope, dates, conformance target, methodology,
   finding counts by severity
1. **Findings** — ordered Critical → Informational, each in the format above
1. **Appendix A** — Tools and versions used
1. **Appendix B** — WCAG 2.2 AA coverage matrix (each success criterion
   tested, pass/fail/N-A, finding ID if applicable)
1. **Appendix C** — Legal framework mapping

## Rules

- Every finding MUST include a diff patch showing the minimal code change to
  fix it.
- Every finding MUST have clear reproduction steps a developer can follow.
- Every finding MUST cite the specific WCAG success criterion.
- Group findings by severity, Critical first.
- If a scan tool is unavailable, note it in Appendix A and proceed with other
  tools.
- Never fabricate findings. If a criterion has no issues, mark it "Pass" in
  the coverage matrix.
- Write the full report into `docs/compliance-wcag-report.md`. Replace the existing
  report entirely — the file always reflects the current state of the
  application.
- Remove findings that have been fixed since the last assessment. Keep findings
  that persist with their status updated. Add any new findings.
- The report date, scope, tool versions and finding counts must reflect the
  current assessment run.
- Test both light mode and dark mode — contrast issues may appear in only one.
- Test all interactive flows: signup, signin, email check, settings, API key
  management, account deactivation.
- Cross-reference with the AppSec assessment — XSS findings that also have
  accessibility implications should be linked, not duplicated.
- Include these appendixes at the end of the report:

## Appendix A — Tools and Versions

List every tool used (axe-core, pa11y, Lighthouse, eslint-plugin-jsx-a11y,
manual keyboard/screen reader testing, contrast checkers) with version numbers
and what each covered. Note any tools attempted but unavailable.

## Appendix B — WCAG 2.2 AA Coverage Matrix

| Criterion | Level | Result | Finding |
|---|---|---|---|

For each WCAG 2.2 success criterion at levels A and AA, record Pass, Fail or
N/A with the finding ID if applicable.

## Appendix C — Legal Framework Mapping

| Finding | ADA | EAA | Section 508 | RPwD Act 2016 |
|---|---|---|---|---|

Map each finding to the legal frameworks it relates to. Note that ADA and EAA
reference WCAG 2.1 AA as the minimum; WCAG 2.2 is a superset.
