#!/usr/bin/env python3
"""
Deploy the project into its Kibana space. Idempotent: everything is upserted by name/id, nothing is deleted.

  python3 deploy.py all
  python3 deploy.py <phase> [<phase> ...]       # phases: see PHASES at the bottom

Conventions: every object carries the project prefix (ids "<prefix>-…", names "<PREFIX> · …") and every rule the
project tag, so views filter on the tag and cleanup is exact. Never touch other spaces or objects we didn't create.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import demolib as L

ROOT = L.ROOT
WF_DIR = ROOT / "workflows"
RULES_DIR = ROOT / "rules"
STATE_FILE = ROOT / "scripts" / "deployed.json"
state: dict = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}


def save_state() -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2) + "\n")


def ok(st: int) -> bool:
    return 200 <= st < 300


# ── Packages ─────────────────────────────────────────────────────────────────
PACKAGES: list[str] = []          # integration packages, installed FIRST (templates, pipelines, mappings)


def deploy_packages() -> None:
    for p in PACKAGES:
        st, d = L.kb("GET", f"/api/fleet/epm/packages/{p}")
        if d.get("item", {}).get("status") == "installed":
            print(f"  = {p} installed {d['item'].get('version')}")
            continue
        st, d = L.kb("POST", f"/api/fleet/epm/packages/{p}", {"force": True}, timeout=300)
        print(f"  {'+' if ok(st) else '!'} {p} HTTP {st}")


# ── Lookup indices (index.mode: lookup, for ES|QL LOOKUP JOIN) ───────────────
LOOKUPS: dict[str, dict] = {}     # name -> {"mappings": {...}, "rows": [...]}


def deploy_lookups() -> None:
    for name, spec in LOOKUPS.items():
        if L.es("HEAD", f"/{name}")[0] != 200:
            st, d = L.es("PUT", f"/{name}", {"settings": {"index.mode": "lookup"}, "mappings": spec["mappings"]})
            print(f"  + {name} HTTP {st}")
        lines = []
        for row in spec["rows"]:
            lines += [json.dumps({"index": {"_index": name, "_id": str(row.get("id") or row[next(iter(row))])}}), json.dumps(row)]
        st, d = L.es("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
        print(f"  = {name}: {len(spec['rows'])} rows (errors={d.get('errors')})")


# ── Detection rules (rules/*.json, one rule per file, rule_id = "<prefix>-…") ─

def deploy_rules_custom() -> None:
    """Development path: deploy rules/*.json as CUSTOM rules through the detection API (editable in the UI). The packaged path below is the product."""
    for f in sorted(RULES_DIR.glob("shi-*.json")):
        rule = json.loads(f.read_text())
        rule.setdefault("tags", [])
        if L.TAG not in rule["tags"]:
            rule["tags"].append(L.TAG)
        st, d = L.kb("GET", f"/api/detection_engine/rules?rule_id={rule['rule_id']}")
        if st == 200:
            st, d = L.kb("PUT", "/api/detection_engine/rules", rule)
            verb = "~"
        else:
            st, d = L.kb("POST", "/api/detection_engine/rules", rule)
            verb = "+"
        print(f"  {verb if ok(st) else '!'} {rule['name']} HTTP {st}" + ("" if ok(st) else f" {json.dumps(d)[:300]}"))



# ── Detection rules shipped in the Fleet package (kibana/security_rule) ──────
PKG_RULES = ROOT / "package" / "shirudo" / "kibana" / "security_rule"
PREBUILT = "/internal/detection_engine/prebuilt_rules"


def packaged_rules() -> dict[str, int]:
    out = {}
    for f in sorted(PKG_RULES.glob("shirudo-*.json")):
        a = json.loads(f.read_text())["attributes"]
        out[a["rule_id"]] = a["version"]
    return out


def space_rules() -> list[dict]:
    st, d = L.kb("GET", "/api/detection_engine/rules/_find?per_page=500")
    return d.get("data", []) if st == 200 else []


def deploy_rules() -> None:
    """Install the package's rules as prebuilt (immutable) rules in the project space, upgrade the ones whose version moved, enable them,
    and disable the old API-deployed twins. Only rule_ids the package ships are ever touched."""
    want = packaged_rules()
    have = {r["rule_id"]: r for r in space_rules() if r.get("rule_id", "").startswith("shirudo-")}
    todo = [{"rule_id": rid, "version": v} for rid, v in want.items() if rid not in have]
    if todo:
        st, d = L.kb("POST", f"{PREBUILT}/installation/_perform", {"mode": "SPECIFIC_RULES", "rules": todo}, internal=True)
        print(f"  + install {len(todo)} rules HTTP {st}", d.get("summary") if st == 200 else json.dumps(d)[:300])
    stale = [rid for rid, v in want.items() if rid in have and have[rid].get("version", 0) < v]
    if stale:
        st, rev = L.kb("POST", f"{PREBUILT}/upgrade/_review", {"page": 1, "per_page": 100}, internal=True)   # no filter (its schema differs); we keep only our own rule_ids below
        pick = [{"rule_id": x["rule_id"], "revision": x["revision"], "version": x["target_rule"]["version"]}
                for x in (rev.get("rules", []) if st == 200 else []) if x["rule_id"] in stale]
        st, d = L.kb("POST", f"{PREBUILT}/upgrade/_perform", {"mode": "SPECIFIC_RULES", "pick_version": "TARGET", "rules": pick}, internal=True)
        print(f"  ~ upgrade {len(pick)} rules HTTP {st}", d.get("summary") if st == 200 else json.dumps(d)[:300])
    have = {r["rule_id"]: r for r in space_rules() if r.get("rule_id", "").startswith("shirudo-")}
    off = [r["id"] for r in have.values() if not r.get("enabled")]
    if off:
        st, d = L.kb("POST", "/api/detection_engine/rules/_bulk_action", {"action": "enable", "ids": off})
        print(f"  enable {len(off)} rules HTTP {st}", (d.get("attributes", {}).get("summary") if isinstance(d, dict) else ""))
    twins = [r["id"] for r in space_rules() if r.get("rule_id", "").startswith("shi-") and r.get("enabled")]
    if twins:
        st, d = L.kb("POST", "/api/detection_engine/rules/_bulk_action", {"action": "disable", "ids": twins})
        print(f"  disabled {len(twins)} old API-deployed twins (shi-*) HTTP {st}")
    miss = [rid for rid in want if rid not in have]
    print(f"  = {len(have)}/{len(want)} packaged rules present; versions " + ", ".join(f"{rid[8:]}:{r.get('version')}" for rid, r in sorted(have.items()))[:300]
          + (f"; MISSING {miss}" if miss else ""))


# ── Workflows (workflows/*.yaml; __PLACEHOLDER__ tokens rendered here) ───────

def render(text: str) -> str:
    """Fill deploy-time placeholders: child workflow ids, gateway URL, project values."""
    subs = {"__SPACE__": L.SPACE, "__PREFIX__": L.PREFIX, "__MOCK_URL__": L.MOCK_URL}
    subs.update({f"__WF_{k.upper()}__": v for k, v in state.get("workflows", {}).items()})
    for k, v in subs.items():
        text = text.replace(k, v or "")
    return text


def _wf_key(f: Path) -> str:
    """'ar-10-enrichment.yaml' → '10', so a parent references the child as __WF_10__."""
    m = re.search(r"(\d+)", f.stem)
    return m.group(1) if m else f.stem.upper().replace("-", "_")


def deploy_workflows() -> None:
    # workflow.execute needs the child's id, which exists only after the child is deployed: keep making passes,
    # deploying every file whose placeholders all resolve, until nothing is left.
    state.setdefault("workflows", {})
    pending = sorted(WF_DIR.glob("*.yaml"))
    while pending:
        progressed = []
        for f in pending:
            text = render(f.read_text())
            if "__WF_" in text:
                continue
            name = next(line.split(":", 1)[1].strip().strip('"\'') for line in text.splitlines() if line.startswith("name:"))
            state["workflows"][_wf_key(f)] = L.wf_upsert(text, name)
            print(f"  = {name} → {state['workflows'][_wf_key(f)]}")
            progressed.append(f)
        if not progressed:
            sys.exit(f"  ! unresolved __WF_*__ placeholders in: {[f.name for f in pending]}")
        pending = [f for f in pending if f not in progressed]
    save_state()


# ── Dashboards (built by build_dashboards.py) ───────────────────────────────

def deploy_dashboards() -> None:
    for f in sorted((ROOT / "dashboards").glob("*.ndjson")):
        d = L.so_import(f)
        print(f"  = {f.name}: {d.get('successCount')} objects")


# ── Space and our own package ────────────────────────────────────────────────

def deploy_space() -> None:
    st, d = L.kb("GET", f"/api/spaces/space/{L.SPACE}", space="default")
    if st == 200:
        print(f"  = space {L.SPACE} exists")
        return
    st, d = L.kb("POST", "/api/spaces/space", {"id": L.SPACE, "name": "Shirudo", "initials": "SH", "color": "#00BFB3",
                 "description": "Shirudo integration: ECS data, Session View, block alerts", "solution": "security"}, space="default")
    print(f"  {'+' if ok(st) else '!'} space {L.SPACE} HTTP {st}" + ("" if ok(st) else f" {json.dumps(d)[:300]}"))


def deploy_package() -> None:
    import install_package
    install_package.main(space=L.SPACE)      # from the project space: the packaged dashboards install there


PHASES = {
    "space": deploy_space,
    "package": deploy_package,
    "packages": deploy_packages,
    "lookups": deploy_lookups,
    "rules": deploy_rules,
    "rules-custom": deploy_rules_custom,
    "workflows": deploy_workflows,
    "dashboards": deploy_dashboards,
}


DEFAULT = ["space", "package", "rules"]        # what "all" means for this project: space, Fleet package (dashboards), packaged rules


def main(argv: list[str]) -> None:
    want = argv or ["all"]
    phases = DEFAULT if want == ["all"] else want
    for p in phases:
        if p not in PHASES:
            sys.exit(f"unknown phase {p}; choose from: all {' '.join(PHASES)}")
        print(f"[{p}]")
        PHASES[p]()


if __name__ == "__main__":
    main(sys.argv[1:])
