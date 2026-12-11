---
name: spec-threat-map
description: >-
  Find security & business-logic flaws by mapping a Spec-Driven-Development spec (GitHub Spec Kit / a
  `.specify/` tree: constitution, per-feature spec.md FRs, data-model.md, contracts/) to its code. The spec
  is the product's INTENT — the test oracle you normally never get — so this is strongest for business-logic,
  broken access control / IDOR / multi-tenancy, state-machine, quota/economic and integrity flaws, plus
  design-level STRIDE; it also targets (not detects) injection/SSRF by locating sinks. Builds a Structured
  Intent Model, inverts every MUST into a spec-traceable abuse case, then checks whether the code enforces it
  (`spec ≠ code` is the detector). Use when asked to threat-model / audit / pentest a repo that ships a
  `.specify/` or `specs/NNN-*/` tree, to review an SDD feature spec, or to hunt bugs in a Spec Kit adopter.
  AUTHORIZED testing only; static phases need only a clone, live confirmation needs explicit go-ahead.
---

# Spec-Driven Threat Mapping (SDTM)

A Spec Kit repo publishes the product's **intent** in structured form (`.specify/memory/constitution.md`,
per-feature `specs/NNN-*/spec.md` functional requirements, `data-model.md`, `contracts/`, `tasks.md`).
Business-logic / authz / workflow bugs are invisible to SAST/DAST because the code never states intent — a
feature and its abuse are the same code path. SDTM turns the written intent into a threat model and a
**spec-traceable abuse-case suite**, then checks whether the code actually enforces each rule. **The gap
between spec and code is the detector.**

> **Rules of engagement.** Static phases (0–3) run on a clone you're authorized to read — OSS is fine. Live
> confirmation (Phase 4) only against a target you own or are explicitly authorized to test, with **benign
> PoCs** and **your own accounts**, never destructive actions on real data. A spec finding is a *lead* until
> confirmed against code and/or a live system — say so. For OSS, confirmed divergences go through responsible
> disclosure. Confirm authorization and scope before Phase 4.

## Scope of power (set expectations up front)
- 🟢 **Strong:** business logic, broken access control / BOLA / IDOR, multi-tenancy, state machines, quota /
  economic abuse, mass-assignment, and design-level STRIDE (auth/session/token/SSRF-by-design/PII).
- 🟡 **Targeting only:** injection / XSS / deserialization / memory safety — the spec locates where untrusted
  data enters and where it's rendered/executed; it does not detect the bug. Hand those to DAST / a sink review.
- Only works where a spec exists: OSS Spec Kit adopters or authorized engagements where you're given `.specify/`.

## Phase 0 — Acquire & vet (reject scaffold)
Clone at a pinned commit; record repo + SHA + date. Locate and inventory the SDD tree, then **confirm it's not
just `specify init` scaffold** — you need real per-feature specs with functional requirements, not an empty
template constitution.

```bash
git clone --depth 1 <repo> target && cd target && git rev-parse HEAD
find .specify specs .sdd -type f 2>/dev/null | sort          # SDD flavors: .specify/, specs/NNN-*/, .sdd/
grep -rlE '^- \**[0-9A-Z]{2,4}-?FR-?[0-9]' specs .specify 2>/dev/null   # feature specs with FRs = real
ls specs/*/spec.md 2>/dev/null | wc -l                        # >0 substantive specs; 0 or only constitution = scaffold, stop
```
Classify the product: tenancy model? money/PII? which specs are **security-relevant** (auth, limits, access,
isolation, trust boundaries, webhooks/URLs)? Prioritise those. Map the code layout to the specs (handlers,
serializers, filters, services) so Phase 3 is fast.

## Phase 1 — Build the SIM (Structured Intent Model)
Read the artifacts and normalise into the one central artifact. Fill this skeleton:
- **Actors / roles** + auth mechanism (session/API-key/OAuth/tenant scoping; who is "admin").
- **Resources / entities** + **ownership** + **sensitivity** tag (PII / financial / secret / public).
- **Capability matrix** — `role × resource × action → ALLOW/DENY`, as *intended*.
- **State machines** — per entity: states, **legal** transitions, guards, terminal/"once" states.
- **Invariants** — every MUST/SHOULD, uniqueness, limit, quota, monetary/rounding rule, ordering constraint,
  read-only/derived field.
- **Trust boundaries & external deps** — 3rd-party calls, webhooks/callbacks, inbound vs outbound, what's
  server-set vs client-supplied.
- **Gap ledger** — every `assumption`, `non-goal`, `out-of-scope`, `[NEEDS CLARIFICATION]`. (The documented
  attack surface.)
- **API surface** — endpoints/params from `contracts/` + the authz each route should enforce.

Tag each SIM line with the spec clause that introduced it (`007-FR-006`) — that citation rides every finding.

**Shortcut:** if the repo already ships a ThreatSpec/OTM `threat-model.yaml` (from `spec-kit-threatspec`), don't
rebuild the SIM by hand — seed it: `python3 scripts/sdtm_threatmodel.py ingest <repo>/specs/NNN-*/threat-model.yaml
-o sim-seed.md`. See `references/threatspec-interop.md`. Treat a consumed model as the maintainer's intent (possibly
stale) — verify each line against current code.

## Phase 2 — Enumerate threats (two engines)
**Engine A — design-flaw (spec-is-wrong).** STRIDE/LINDDUN over the SIM. Does the *design itself* break a
principle? (reusable single-use token, "no rate limit" by design, PII/secret in URL, authz decided from a
client-supplied field, weak crypto). Reportable from the spec alone, pre-code.

**Engine B — abuse-case inversion (code-doesn't-enforce-spec).** Mechanically negate every intended rule into
a test, tagged by class. Full rule-book + the recurring anti-patterns in
`references/inversion-rulebook.md`. In short: forbidden `(role,resource,action)` → call it; "owner-only" →
cross-tenant id; legal transitions → force an illegal one; "once/limit/quota" → replay + race; server-set /
derived / immutable field → set it; URL/host input crossing outbound → internal target.

## Phase 3 — Conformance mapping (the detector)
For each MUST / abuse case, locate the enforcing code path (the authz guard, the validation, the lock, the
test). Verdict per rule: **ENFORCED** (guard + ideally a test) · **UNENFORCED** (no guard → divergence lead) ·
**UNCLEAR** (needs live). Grep recipes per stack and the known-recurring anti-patterns (unrestricted queryset,
fail-open on error, package-global request state, missing rollback, off-by-one on a limit) are in
`references/inversion-rulebook.md`. Every MUST with no enforcing path and no test is the highest-value lead.

## Phase 4 — Live confirmation (optional, AUTHORIZED)
Promote leads to CONFIRMED-LIVE only here. Route through an intercepting proxy (Caido/Burp), benign PoC,
**your own accounts**, no destructive/state-changing actions on real data, delete test objects. Design-flaws
from Engine A can be reported without this. Concurrency/race leads need a small harness (N parallel requests);
fail-open/rollback leads need an induced failure. See `references/reporting.md` for the proxy + evidence procedure.

## Phase 5 — Triage & report
Every finding carries three tags + traceability, and cites its spec clause:
- **Type:** DESIGN-FLAW (spec wrong) · DIVERGENCE (code ≠ spec) · GAP (under-specified → unprotected)
- **Confidence:** CONFIRMED-LIVE · CODE-CONFIRMED · SPEC-LEAD
- **Class + severity** (CWE/OWASP) + the spec clause (`spec.md §FR-012`) + code `file:line` + repro.
- Severity weight = resource sensitivity × likelihood control missing × ease of confirmation.
Deliverables: per-target MD report (+ the SIM + the abuse-case matrix), findings-tracker rows, and proxy
evidence for anything confirmed live. Format, finding taxonomy and the tracker schema: `references/reporting.md`.

**Also emit a machine-readable model:** `python3 scripts/sdtm_threatmodel.py emit model.input.json -o
threat-model.yaml --source-root <clone> --schema <threatspec>/schemas/threat-model.schema.json` — intended invariants
→ `requirements (SR-###)`, findings → open `threats`, conformance verdicts → `verification` (ENFORCED=pass/verified,
DIVERGENCE=fail/missing). It's an Open-Threat-Model/`spec-kit-threatspec`-compatible superset, so it interoperates
with `threatspec.sh check` and SARIF tooling. Mapping + the input shape: `references/threatspec-interop.md`.

## Deliverables layout
Write to `<engagement>/<target>/`: `SDTM_<target>_<date>.md` (report, incl. the cleared-ENFORCED positives —
a clean invariant is a result), with evidence under `evidence/`. Record confirmed findings in whatever tracker
you use (issue tracker, Notion, a spreadsheet); keep the per-target MD report as the source of truth.

## Pitfalls
- Specs go stale / aspirational / incomplete — a divergence is a hypothesis; confirm against code (Phase 3)
  then live (Phase 4) before calling it real. Don't over-claim a SPEC-LEAD as a confirmed vuln.
- Disciplined repos (constitution mandates tests) mostly come back ENFORCED — that's still a valuable audit
  result, and the one cross-clause gap it leaves is the prize. Loose repos (Draft specs) are where divergences
  cluster; weight effort there.
- Gaps ≠ vulns, but under-specified ≈ under-implemented — worth a look.
