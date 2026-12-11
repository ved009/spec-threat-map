# Spec-Driven Threat Mapping (SDTM)

**A security-research methodology — packaged as a [Claude Code](https://claude.com/claude-code) skill — for finding security and business-logic flaws in [Spec-Driven Development](https://github.com/github/spec-kit) projects by mapping the spec against the code.**

A Spec Kit repo publishes the product's **intent** in structured form (`.specify/memory/constitution.md`, per-feature `specs/NNN-*/spec.md` functional requirements, `data-model.md`, `contracts/`). That intent is the test oracle you normally never get. Business-logic, access-control and workflow bugs are invisible to SAST/DAST because the code never states intent — a feature and its abuse are the same code path. SDTM turns the written intent into a threat model and a **spec-traceable abuse-case suite**, then checks whether the code actually enforces each rule.

> **The gap between spec and code is the detector.** `spec ≠ code` → a lead.

## What it's good at

- 🟢 **Strong:** business logic, broken access control / BOLA / IDOR, multi-tenancy, state machines, quota / economic abuse, mass-assignment, integrity, and design-level STRIDE (auth / session / token / SSRF-by-design / PII).
- 🟡 **Targeting only:** injection / XSS / deserialization / memory safety — the spec locates where untrusted data enters and where it's rendered/executed; it does not *detect* the bug. Hand those to DAST or a sink review.
- Only works where a spec exists: open-source Spec Kit adopters, or authorized engagements where you're given the `.specify/` tree.

## ⚖️ Rules of engagement (read first)

This is a tool for **authorized, good-faith security research only.**

- Static phases (0–3) run on a source clone you are **authorized to read** — public open-source is fine.
- Live confirmation (Phase 4) runs **only** against a target you own or are **explicitly authorized** to test, with **benign proof-of-concept only** (never a working exploit or exfiltration), using **your own test accounts**, and with **no destructive or state-changing actions on real data**.
- A spec finding is a **lead** until confirmed against code and/or a live system — label it as such; under-claiming beats over-claiming.
- Findings in open-source adopters go through **responsible disclosure** to the maintainer. Don't publish a confirmed vulnerability before the maintainer has had a chance to fix it.

You are responsible for staying within the law and your authorization. The authors provide this methodology for defensive and research use and accept no liability for misuse.

## The method (5 phases)

| Phase | What |
|---|---|
| **0 — Acquire & vet** | Clone at a pinned commit; inventory the SDD tree; **reject scaffold-only** repos (a bare `specify init` with no per-feature specs has no oracle). |
| **1 — Structured Intent Model (SIM)** | Normalize the spec into actors/roles, resources + ownership + sensitivity, a capability matrix, state machines, invariants (every MUST), trust boundaries, a gap ledger, and the API surface. Tag every line with the spec clause that introduced it. |
| **2 — Enumerate threats (two engines)** | **A — design-flaw:** STRIDE/LINDDUN over the SIM (is the *design itself* wrong?). **B — abuse-case inversion:** mechanically negate every intended MUST into a spec-traceable test. |
| **3 — Conformance mapping (the detector)** | For each MUST / abuse case, find the enforcing code path. Verdict: **ENFORCED** · **UNENFORCED** (divergence lead) · **UNCLEAR**. Every MUST with no enforcing path and no test is the highest-value lead. |
| **4 — Live confirmation** *(optional, authorized)* | Promote leads to confirmed with a benign PoC through an intercepting proxy, on your own accounts. |
| **5 — Triage & report** | Every finding carries **Type** (design-flaw / divergence / gap) × **Confidence** (confirmed-live / code-confirmed / spec-lead) × class + severity, and cites the exact **spec clause + code `file:line`**. |

Full details, the inversion rule-book, the recurring anti-patterns, and the reporting taxonomy are in [`SKILL.md`](SKILL.md) and [`references/`](references/).

## Repository contents

| Path | What |
|---|---|
| [`SKILL.md`](SKILL.md) | The skill entry point — the full 5-phase methodology, with the YAML frontmatter Claude Code loads. |
| [`references/inversion-rulebook.md`](references/inversion-rulebook.md) | How to turn each SIM element into a spec-traceable abuse case, plus the recurring anti-patterns and per-stack grep recipes for the conformance pass. |
| [`references/reporting.md`](references/reporting.md) | Finding taxonomy, the Markdown report template, the evidence/proxy procedure, and disclosure guidance. |
| [`references/threatspec-interop.md`](references/threatspec-interop.md) | How SDTM reads and writes the Open-Threat-Model / [`spec-kit-threatspec`](https://github.com/hupe1980/spec-kit-threatspec) `threat-model.yaml` format. |
| [`scripts/sdtm_threatmodel.py`](scripts/sdtm_threatmodel.py) | `emit` an SDTM invariant-model (JSON) → an OTM-compatible `threat-model.yaml`; `ingest` an existing OTM model → a SIM seed. |
| [`examples/`](examples/) | A small **fictional** invariant-model (`threat-model.input.json`) and its emitted `threat-model.yaml`, so the tooling runs end-to-end out of the box. |

## Requirements

- **To run the methodology:** [Claude Code](https://claude.com/claude-code) (or any agent that can load a skill / follow `SKILL.md`), plus the usual static-analysis staples — `git`, `grep`/`ripgrep`, and your editor. Live confirmation (Phase 4) additionally wants an intercepting proxy such as [Caido](https://caido.io) or Burp.
- **To run the interop script** (`scripts/sdtm_threatmodel.py`): Python 3.8+ and [`PyYAML`](https://pypi.org/project/PyYAML/). [`jsonschema`](https://pypi.org/project/jsonschema/) is optional (enables `--schema` validation; skipped if absent).

```bash
pip install -r requirements.txt
```

## Install as a Claude Code skill

Clone (or copy) this repo into your Claude Code skills directory as `spec-threat-map`:

```bash
# user-level (available in every project)
git clone https://github.com/ved009/spec-threat-map.git ~/.claude/skills/spec-threat-map

# — or — project-level (available in one project)
git clone https://github.com/ved009/spec-threat-map.git .claude/skills/spec-threat-map
```

Claude Code discovers the skill from the frontmatter in `SKILL.md`. In a session, invoke it with `/spec-threat-map`, or just ask Claude to "threat-model this Spec Kit repo" / "audit the `.specify/` tree in this project" and it will load the skill automatically.

> Not a Claude Code user? `SKILL.md` + `references/` are self-contained plain Markdown — read them as a methodology and run the phases by hand.

## Run the interop tooling

Emit a ThreatSpec / OTM-compatible model from an SDTM invariant-model (see the shape in [`examples/threat-model.input.json`](examples/threat-model.input.json)):

```bash
python3 scripts/sdtm_threatmodel.py emit examples/threat-model.input.json -o threat-model.yaml
# optional: hash the real spec files + validate against the ThreatSpec schema
python3 scripts/sdtm_threatmodel.py emit model.input.json -o threat-model.yaml \
  --source-root /path/to/clone --schema /path/to/threat-model.schema.json
```

Seed a SIM from an adopter's existing OTM `threat-model.yaml`:

```bash
python3 scripts/sdtm_threatmodel.py ingest /path/to/threat-model.yaml -o sim-seed.md
```

## Background

SDTM is the offensive, conformance-audit counterpart to build-time threat modeling: ThreatSpec proves *"a test exists and passed"*; SDTM's evidence is *"the shipped code at `file:line` enforces (or violates) the invariant."* It shares the Open Threat Model graph, so its output interoperates with `threatspec.sh check` and SARIF tooling.

## License

MIT — see [`LICENSE`](LICENSE).
