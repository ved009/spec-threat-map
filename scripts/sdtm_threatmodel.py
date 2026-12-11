#!/usr/bin/env python3
"""SDTM <-> ThreatSpec / Open Threat Model (OTM 0.2.0) interop.

emit    an SDTM invariant-model (JSON) -> a ThreatSpec-compatible threat-model.yaml
        (intended invariants -> requirements SR-###; the risk each guards -> threats;
         the intended control -> mitigations; the Phase-3 conformance verdict -> verification).
ingest  an existing ThreatSpec/OTM threat-model.yaml -> a SIM-seed Markdown to bootstrap Phase 1.

Deps: PyYAML (as ThreatSpec). jsonschema optional (validation skipped if absent).
Usage:
  sdtm_threatmodel.py emit  model.json  -o threat-model.yaml [--source-root DIR] [--schema schema.json]
  sdtm_threatmodel.py ingest threat-model.yaml -o sim-seed.md
"""
import argparse, hashlib, json, os, re, sys, datetime
import yaml

VERDICT = {  # SDTM conformance verdict -> (threat.status, mitigation.status, verification.result, verification.verdict)
    "enforced":   ("mitigated", "verified",  "pass",         "verified"),
    "divergence": ("open",      "rejected",  "fail",         "missing"),
    "gap":        ("open",      "required",  "partial",      "partial"),
    "lead":       ("open",      "planned",   "inconclusive", "missing"),
}
CONF_METHOD = {"confirmed-live": "test", "confirmed": "test", "code-confirmed": "review", "spec-lead": "review"}


def slug(s):
    return re.sub(r"[^a-z0-9.-]+", "-", str(s).lower()).strip("-") or "x"


def sha256_of(root, path):
    try:
        with open(os.path.join(root or ".", path), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def emit(model, source_root=None):
    ts = {"version": model.get("threatspec", {}).get("version", "0.1"),
          "generated": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
          "profiles": model.get("threatspec", {}).get("profiles", ["stride"])}
    if model.get("actors"):
        ts["actors"] = model["actors"]
    srcs = []
    for s in model.get("sources", []):
        entry = {"path": s["path"]}
        h = sha256_of(source_root, s["path"]) if source_root else s.get("sha256")
        if h:
            entry["sha256"] = h
            srcs.append(entry)  # schema requires sha256 on a source; drop sources we can't hash
    if srcs:
        ts["sources"] = srcs

    doc = {"otmVersion": "0.2.0", "project": model["project"], "threatspec": ts}
    if model.get("trustZones"):
        doc["trustZones"] = [{"id": z["id"], "name": z["name"],
                              **({"description": z["description"]} if z.get("description") else {}),
                              **({"risk": {"trustRating": z["trustRating"]}} if "trustRating" in z else {})}
                             for z in model["trustZones"]]
    if model.get("assets"):
        doc["assets"] = [{"id": a["id"], "name": a["name"],
                          **({"description": a["description"]} if a.get("description") else {}),
                          **({"attributes": {k: a[k] for k in ("classification", "owner") if a.get(k)}}
                             if a.get("classification") or a.get("owner") else {})}
                         for a in model["assets"]]

    threats, mitigations, requirements, verification, decisions = [], [], [], [], []
    for inv in model["invariants"]:
        key = inv.get("key") or slug(inv.get("sr") or inv["statement"][:24])
        tstatus, mstatus, vresult, vverdict = VERDICT[inv["conformance"]["verdict"]]
        th = inv["threat"]
        tid = th.get("id") or f"threat.{slug(key)}"
        threats.append({
            "id": tid, "name": th["name"], "categories": th["categories"],
            **({"cwes": th["cwes"]} if th.get("cwes") else {}),
            "risk": {"likelihood": th.get("likelihood", 50), "impact": th.get("impact", 50)},
            "attributes": {"status": tstatus,
                           **({"severity": th["severity"]} if th.get("severity") else {}),
                           **({"actor": th["actor"]} if th.get("actor") else {}),
                           **({"assets": th["assets"]} if th.get("assets") else {}),
                           **({"technique": th["technique"]} if th.get("technique") else {}),
                           "source": inv.get("clause", ""),
                           "notes": inv["conformance"].get("note", "")}})
        mid = f"mitigation.{slug(key)}"
        mitigations.append({"id": mid, "name": inv.get("control", inv["statement"][:80]),
                            "attributes": {"threats": [tid], "kind": inv.get("kind", "preventive"),
                                           "requirements": [inv["sr"]], "status": mstatus}})
        requirements.append({"id": inv["sr"], "statement": inv["statement"],
                             "priority": inv.get("priority", "P2"), "mitigations": [mid],
                             **({"acceptance": inv["acceptance"]} if inv.get("acceptance") else {}),
                             "method": CONF_METHOD.get(inv["conformance"].get("confidence", "spec-lead"), "review"),
                             **({"evidence": [inv["conformance"]["evidence"]]} if inv["conformance"].get("evidence") else {})})
        verification.append({"id": f"verification.{slug(key)}", "requirement": inv["sr"],
                             "method": CONF_METHOD.get(inv["conformance"].get("confidence", "spec-lead"), "review"),
                             "evidence": inv["conformance"].get("evidence", "see report"),
                             "result": vresult, "verdict": vverdict,
                             "justification": inv["conformance"].get("note", "")})
        if inv.get("spec_accepted"):  # spec explicitly accepted the risk (e.g. a design decision) -> OTM decision
            decisions.append({"id": f"decision.{slug(key)}", "threat": tid, "status": "accepted",
                              "owner": inv["spec_accepted"].get("owner", "maintainer"),
                              "rationale": inv["spec_accepted"]["rationale"],
                              "expires": inv["spec_accepted"].get("expires", "2099-12-31")})

    doc.update({"threats": threats, "mitigations": mitigations, "requirements": requirements,
                "verification": verification, "decisions": decisions})
    return doc


def ingest(doc):
    ts = doc.get("threatspec", {})
    out = [f"# SIM seed (from {doc.get('project', {}).get('name', '?')} threat-model.yaml)\n"]
    out.append("> Consumed an existing ThreatSpec/OTM model as the Phase-1 Structured Intent Model seed. "
               "Verify every line against current code before asserting (SDTM is adversarial; the model may be stale).\n")
    if ts.get("actors"):
        out.append("## Actors\n" + "\n".join(f"- **{a['id']}** ({a.get('trust','?')}): {a.get('name','')} — {a.get('description','')}" for a in ts["actors"]) + "\n")
    if doc.get("assets"):
        out.append("## Assets (ownership / sensitivity)\n" + "\n".join(
            f"- **{a['id']}**: {a['name']} — {a.get('attributes',{}).get('classification','?')}" for a in doc["assets"]) + "\n")
    if doc.get("trustZones"):
        out.append("## Trust zones\n" + "\n".join(f"- **{z['id']}**: {z['name']} — {z.get('description','')}" for z in doc["trustZones"]) + "\n")
    if doc.get("requirements"):
        out.append("## Invariants to invert (requirements) → write the abuse case + conformance check for each\n"
                   "| SR | statement | invert into (abuse case) | conformance verdict so far |\n|---|---|---|---|")
        vmap = {v["requirement"]: v for v in doc.get("verification", [])}
        for r in doc["requirements"]:
            v = vmap.get(r["id"], {})
            out.append(f"| {r['id']} | {r['statement'][:90]} | _TODO: negate this MUST_ | {v.get('result','unchecked')}/{v.get('verdict','')} |")
        out.append("")
    opens = [t for t in doc.get("threats", []) if t.get("attributes", {}).get("status") == "open"]
    if opens:
        out.append("## Open threats carried over (treat as leads to confirm)\n" + "\n".join(
            f"- **{t['id']}** [{t.get('attributes',{}).get('severity','?')}] {t['name']} (source {t.get('attributes',{}).get('source','?')})" for t in opens) + "\n")
    return "\n".join(out)


def maybe_validate(doc, schema_path):
    if not schema_path:
        return
    try:
        import jsonschema
    except ImportError:
        print("  (jsonschema not installed; skipped schema validation)", file=sys.stderr)
        return
    with open(schema_path) as f:
        jsonschema.validate(doc, json.load(f))
    print("  schema: VALID (ThreatSpec OTM superset)", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("emit"); e.add_argument("input"); e.add_argument("-o", "--out"); e.add_argument("--source-root"); e.add_argument("--schema")
    g = sub.add_parser("ingest"); g.add_argument("input"); g.add_argument("-o", "--out")
    a = ap.parse_args()

    if a.cmd == "emit":
        with open(a.input) as f:
            doc = emit(json.load(f), a.source_root)
        maybe_validate(doc, a.schema)
        out = yaml.safe_dump(doc, default_flow_style=False, sort_keys=False, width=110, allow_unicode=True)
        (open(a.out, "w").write(out) if a.out else sys.stdout.write(out))
        if a.out:
            print(f"wrote {a.out} ({len(doc['requirements'])} requirements, {len(doc['threats'])} threats, "
                  f"{sum(1 for t in doc['threats'] if t['attributes']['status']=='open')} open)", file=sys.stderr)
    else:
        with open(a.input) as f:
            md = ingest(yaml.safe_load(f))
        (open(a.out, "w").write(md) if a.out else sys.stdout.write(md))
        if a.out:
            print(f"wrote {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
