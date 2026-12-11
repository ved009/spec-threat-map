# ThreatSpec / Open Threat Model interop

SDTM reads and writes the same `threat-model.yaml` that [`spec-kit-threatspec`](https://github.com/hupe1980/spec-kit-threatspec)
produces — an **Open Threat Model (OTM 0.2.0) superset**. This lets SDTM (a) **consume** an adopter's existing
ThreatSpec model as a ready-made SIM seed, and (b) **emit** its own findings in a format that `threatspec.sh check`,
SARIF tooling, and IriusRisk-style OTM viewers understand. Tool: `scripts/sdtm_threatmodel.py` (PyYAML; jsonschema
optional for validation).

## Why it fits
ThreatSpec is build-time/defensive (prove each mitigation is tested). SDTM is the offensive conformance audit. They
share the OTM graph, so SDTM just fills it adversarially:

| OTM / ThreatSpec key | SDTM meaning |
|---|---|
| `requirements` (`SR-###`, `statement`, `acceptance`) | the spec's **intended invariant** (a MUST) + its inverted abuse case as `given/when/then` |
| `threats` (`status: open`) | an SDTM **finding** — the way the invariant is violated (`cwes`, `severity`, `source`=spec clause, `notes`=code `file:line` + gap) |
| `threats` (`status: mitigated`) | an invariant the code **does** enforce (a cleared positive — still recorded) |
| `mitigations` (`status`) | the **intended control**; `rejected`/`required` when SDTM finds it absent or bypassable, `verified` when enforced |
| `verification` (`result`, `verdict`) | the **Phase-3/4 conformance verdict**: ENFORCED → `pass`/`verified`; DIVERGENCE → `fail`/`missing`; GAP → `partial`; LEAD → `inconclusive`. `evidence` = the code `file:line` (or the PoC/`-race` run) |
| `decisions` (`status: accepted`) | a risk the **spec itself accepted** (e.g. a design `-D#`) that SDTM still flags |

**The key difference from ThreatSpec, in one field:** its `verification.evidence` is "a test exists and passed";
SDTM's `verification.evidence` is "the shipped code at `file:line` enforces / violates the invariant." Same schema,
adversarial content — so a reviewer can diff SDTM's verdicts against ThreatSpec's claimed convergence.

## Emit (Phase 5)
From an SDTM invariant-model JSON (one entry per invariant: `sr`, `clause`, `statement`, `control`, `acceptance`,
`threat{...}`, `conformance{verdict,confidence,evidence,note}`; see `examples/threat-model.input.json`):
```bash
python3 scripts/sdtm_threatmodel.py emit model.input.json \
  -o threat-model.yaml --source-root <clone> --schema <threatspec>/schemas/threat-model.schema.json
```
`--source-root` makes it hash the real spec files into `threatspec.sources[].sha256` (so drift is detectable);
`--schema` validates the result against ThreatSpec's own schema. `verdict ∈ {enforced,divergence,gap,lead}`,
`confidence ∈ {confirmed-live,confirmed,code-confirmed,spec-lead}`.

## Ingest (Phase 1 seed)
If the target repo already ships a ThreatSpec `threat-model.yaml`, don't rebuild the SIM by hand — seed from it:
```bash
python3 scripts/sdtm_threatmodel.py ingest <repo>/specs/NNN-*/threat-model.yaml -o sim-seed.md
```
You get actors / assets / trust-zones and the `requirements` table with a "negate this MUST" column + any carried-over
open threats. Then run Phase 2 (inversion) and Phase 3 (conformance) and **write the verdicts back** via `emit`.

## Caveats
- A consumed model is the *maintainer's* intent, possibly stale or aspirational — verify every line against current
  code (SDTM is adversarial). Treat it as data, not truth.
- OTM reference integrity (dangling ids) is enforced by ThreatSpec's `check` (C2), not the JSON schema; keep ids
  consistent so the emitted file passes `threatspec.sh check` too.
