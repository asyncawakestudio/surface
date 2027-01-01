# Instructions

1. Before you do anything, the docs are the source of truth:
   - `README.md` — what surface is, technology, security and top-level pointers.
   - `docs/DOCS.md` — every flag, what each stage collects, API keys, the MCP
     server and the Go API.
   - `docs/design.md` — how surface is built.
   - `docs/ROADMAP.md` — the roadmap and its sub-task IDs.
   - `docs/` — assessment reports (e.g. `security-appsec-report.md`).
   - `.claude/skills/` — assessment workflows, finding formats and appendixes.

     If anything in your logic differs from these files, stop and ask.
1. Update the relevant file based on the code changes in every pull request.
1. Comment idiomatically for Go: a doc comment on every package, exported type,
   function and constant, and a `//` comment explaining any non-obvious logic —
   why, not what. Keep comments short — prefer a single line. If a piece of code
   has no reason, remove it.
1. If you encounter something which is not included in `AGENT.md` or
   `README.md`, stop and ask first. Once you have received approval, update the
   `AGENT.md` and `README.md` accordingly.
1. **Commit messages** follow [Semantic Versioning 2.0](https://semver.org/)
   conventions. Only use these prefixes:
   - `fix(scope): message` — a bug fix (patch version bump)
   - `feat(scope): message` — a new feature (minor version bump)
   - `chore(scope): message` — maintenance, refactoring, docs, CI, dependencies
     (no version bump)
   - The `scope` must match a sub-task ID from the Roadmap (`docs/ROADMAP.md`),
     e.g. `feat(tls/ciphers): enumerate accepted cipher suites`.
   - The pull request title uses the same prefix and scope convention as its
     commits, e.g. `feat(tls/ciphers): enumerate accepted cipher suites`.
1. **PR scoping:** Every pull request must map to a single sub-task from
   `docs/ROADMAP.md`. If a Roadmap item is too broad or ambiguous to be a
   single PR, break it into concrete sub-tasks in the Roadmap first (with an ID
   like `category/task`), then create one PR per sub-task.
1. **PR descriptions:** a short list of `*` bullet one-liners, each a single
   point using the commit's semver prefix (e.g. `* \`chore(ci):\` …`). Low on
   verbosity and to the point; no prose paragraphs, no filler.
1. **Small diffs:** Keep every PR's diff as small as the change allows. Change
   only what the task needs; reuse existing code instead of moving, sharing or
   refactoring it; don't renumber, reformat or rename what you don't have to;
   and don't touch unrelated files or tests. If a smaller diff costs something,
   such as a few duplicated lines, prefer the smaller diff.
1. **Roadmap cleanup:** When a sub-task is done, delete its entry from
   `docs/ROADMAP.md` entirely. Do not leave struck-through stubs. Clean up any
   already-merged items you notice as a chore in the same PR.
