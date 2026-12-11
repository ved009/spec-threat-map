# SDTM reporting — finding taxonomy, MD report, evidence, tracker

Standard pipeline for every SDTM run: a per-target **Markdown report** (always), **proxy capture** for
anything confirmed live, and **findings-tracker** rows for confirmed/filed findings.

## Finding taxonomy (every finding carries all three + traceability)
- **Type:** `DESIGN-FLAW` (the spec itself is insecure) · `DIVERGENCE` (code doesn't enforce the spec) ·
  `GAP` (under-specified → unprotected).
- **Confidence:** `CONFIRMED-LIVE` (benign PoC against a running target) · `CODE-CONFIRMED` (unambiguous in
  source, no live needed) · `SPEC-LEAD` (hypothesis from the spec; needs code/live confirmation).
- **Class + severity:** CWE / OWASP + Low/Med/High/Crit. Severity = resource sensitivity × likelihood control
  missing × ease of confirmation.
- **Traceability (the SDTM signature):** cite the exact spec clause (`spec.md §007-FR-006`) **and** the code
  `file:line`. A finding without both is not ready.

Do **not** promote a `SPEC-LEAD` to "vulnerability" in the report — label it a lead and give the exact confirm
step. Under-claiming beats over-claiming.

## MD report template (`<engagement>/<target>/SDTM_<target>_<date>.md`)
```
# SDTM — <target> @ <sha>
Method / date / by. Static-only or live. One-line product classification.

## Phase 0 — acquire & vet   (SDD flavor, # feature specs, discipline signal: constitution strength + test mandate)
## Phase 1 — SIM (condensed) (actors/authz, entities+ownership+sensitivity, state machines, key invariants w/ IDs,
                              trust boundaries, gap ledger)
## Phase 2→3 — abuse-case / conformance matrix
  | # | intended invariant (clause) | inverted abuse case | code checked (file:line) | verdict |
## Findings
  - cleared as ENFORCED (positives, with clause+evidence) — a clean invariant IS a result
  - each DIVERGENCE / DESIGN-FLAW / GAP: Type · Confidence · Class · where (file:line) · the gap · fix · confirm-step
## Verdict  (did the gap-detector pay off here? disciplined vs loose)
## Next     (live-confirm steps / disclosure)
```
Always include the **ENFORCED positives** — certifying an invariant with a clause citation is the audit
deliverable even when there's no bug, and it's what distinguishes SDTM from a bug-grep.

## Proxy & evidence (Phase 4 live confirmation only)
Before live probing, set up an intercepting proxy (Caido/Burp) with a project/scope named for the target
(`SDTM_<target>`), drive the benign PoC through it, and keep the request/response pair as evidence. For
race/concurrency leads use a small parallel-request harness (tee the logs if the proxy can't capture
concurrency cleanly). For fail-open / rollback leads, induce the backend failure (e.g. point at an unreachable
dependency, or a quota of 0) and show the guarded action still proceeds / the orphan persists. Save evidence
under `<target>/evidence/` and **gitignore anything with live creds/sessions/keys**.

## Findings tracker
File confirmed / filed findings to whatever tracker you use (an issue tracker, Notion, a spreadsheet). Each
row should carry: the **Type/Confidence** tags, the **spec clause**, the code `file:line`, and CWE/severity.
Keep the per-target MD report as the source of truth; the tracker is the index.

## Disclosure (OSS adopters)
A `CONFIRMED-LIVE` or clear `CODE-CONFIRMED` divergence in an OSS adopter is responsibly disclosed to the
maintainer (check `SECURITY.md` / license). Lead with the spec clause the code violates — maintainers of a
Spec Kit project respond well to "your own `007-FR-006` says X; `create_bucket.go:90` does Y." Benign repro
only; never a working exfil.
