#!/usr/bin/env python3
"""Generate docs/rules.md, the detection rule reference, from rules/*.json (so it cannot drift from the rules).

  python3 gen_docs_rules.py            write docs/rules.md
  python3 gen_docs_rules.py --check    exit 1 if docs/rules.md is out of date (CI)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "rules.md"

GROUPS = [
    ("Blocks: what Shirudo refused", "Shirudo's guards and lockdown said no; these rules make the refusal visible.",
     ["shi-guard-refusals-rose", "shi-bpf-loads-refused", "shi-sandbox-denied", "shi-integrity-refusals-rose", "shi-verdict-tampered",
      "shi-verdict-degraded", "shi-keepalive-silent"]),
    ("Hunts: what kernel-obs observed", "Single events worth a look, from the exec, network, privilege and file tables.",
     ["shi-imds-access", "shi-cred-anomaly", "shi-ptrace-attach", "shi-kernel-load", "shi-sensitive-file-write", "shi-raw-socket"]),
    ("Sessions: process lineage", "Alerts on the `process` stream carry the session fields, so each opens in Kibana's Session View.",
     ["shi-proc-imds-cmdline", "shi-proc-exec-from-tmp", "shi-proc-reverse-shell"]),
    ("Telemetry health", "Whether the data can be trusted.", ["shi-table-overflow"]),
    ("CVE exposure", "Read the documents the exposure job and the reproducer runner write; see [cve-exposure.md](cve-exposure.md).",
     ["shi-cve-shield-failing", "shi-cve-kev-exposed", "shi-cve-inventory-mismatch", "shi-cve-validation-unexpected",
      "shi-cve-exposure-stale", "shi-cve-advisory-stale"]),
]


def mitre(r) -> str:
    out = []
    for t in r.get("threat") or []:
        tech = t["technique"][0]
        sub = (tech.get("subtechnique") or [None])[0]
        label = f"{tech['id']} {tech['name']}" + (f" / {sub['id']} {sub['name']}" if sub else "")
        out.append(f"{t['tactic']['name']}: {label}")
    return "; ".join(out) or "n/a (health or hygiene rule)"


def source(r, table: bool = False) -> str:
    if r["type"] == "esql":
        return ("ES&#124;QL, " if table else "ES|QL, ") + ", ".join(sorted({tok for tok in r["query"].replace("\n", " ").split() if tok.startswith("logs-shirudo")}))
    return "query, " + ", ".join(r.get("index") or [])


def render() -> str:
    rules = {json.loads(p.read_text())["rule_id"]: json.loads(p.read_text()) for p in sorted((ROOT / "rules").glob("shi-*.json"))}
    listed = [rid for _, _, ids in GROUPS for rid in ids]
    missing = sorted(set(rules) - set(listed))
    if missing:
        raise SystemExit(f"gen_docs_rules.py: rules not in any group: {missing}")
    o = ["# Detection rules", "",
         f"{len(rules)} rules, generated from `rules/*.json` by `scripts/gen_docs_rules.py`; do not edit by hand. Every rule carries the tag `Shirudo` and, "
         "where the technique is clear, a MITRE ATT&CK mapping. Each has triage notes; most list known false positives.", "",
         "The Fleet package installs them as prebuilt rules with ids `shirudo-*` (immutable, upgradable). The importable file "
         "`shirudo-rules.ndjson` carries the same rules as editable custom rules with ids `shi-*`, disabled. Use one or the other, not both; see [install.md](install.md).", "",
         "Counters in the *Blocks* group are cumulative per boot, and a healthy host already shows some at boot, so those rules compare the last 5 minutes with the 25 "
         "before it, per `host.boot.id`, and never alert on the level.", "",
         "| Rule | Severity | Runs | Data source |", "|---|---|---|---|"]
    for title, _, ids in GROUPS:
        o.append(f"| **{title}** | | | |")
        for rid in ids:
            r = rules[rid]
            o.append(f"| [{r['name'].removeprefix('Shirudo · ')}](#{rid}) | {r['severity']} | {r['interval']} | {source(r, table=True)} |")
    o.append("")
    for title, blurb, ids in GROUPS:
        o += [f"## {title}", "", blurb, ""]
        for rid in ids:
            r = rules[rid]
            o += [f'### <a id="{rid}"></a>{r["name"].removeprefix("Shirudo · ")}', "",
                  f"`{rid}` · **{r['severity']}** (risk {r['risk_score']}) · every {r['interval']}, looks back {r['from'].removeprefix('now-')} · {source(r)}", "",
                  f"MITRE ATT&CK: {mitre(r)}", "", r["description"].split("\n\nOpen the alert's")[0], ""]
            if r.get("note"):
                o += [r["note"].replace("## Triage", "**Triage**"), ""]
            if r.get("false_positives"):
                o += ["**Known false positives**", ""] + [f"- {x}" for x in r["false_positives"]] + [""]
            o += ["<details><summary>Query</summary>", "", "```" + ("sql" if r["type"] == "esql" else "kuery"), r["query"], "```", "", "</details>", ""]
    return "\n".join(o).rstrip() + "\n"


def main() -> None:
    text = render()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit("docs/rules.md is out of date: run python3 scripts/gen_docs_rules.py")
        print("docs/rules.md is current")
        return
    OUT.write_text(text)
    print("wrote", OUT)


if __name__ == "__main__":
    main()
