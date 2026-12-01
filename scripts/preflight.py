#!/usr/bin/env python3
"""Read-only go/no-go check for the Shirudo integration. Changes nothing.

    python3 preflight.py            PASS / WARN / FAIL per check; exit 1 if any FAIL
Each WARN/FAIL detail names the command that fixes it.
"""
from __future__ import annotations

import fnmatch
import json
import sys
import urllib.parse
from pathlib import Path

import demolib as L

ROOT = L.ROOT
STREAMS = ["health", "process", "block", "exec", "network", "dns", "privilege", "file", "upatch", "validation", "exposure"]
FRESH_MIN = 30
results: list[tuple[str, str, str]] = []


def check(name: str):
    def deco(fn):
        try:
            level, detail = fn()
        except Exception as e:  # noqa: BLE001
            level, detail = "FAIL", f"{type(e).__name__}: {e}"
        results.append((level, name, detail))
        return fn
    return deco


def manifest_version() -> str:
    for ln in (ROOT / "package/shirudo/manifest.yml").read_text().splitlines():
        if ln.startswith("version:"):
            return ln.split(":", 1)[1].strip()
    return "?"


@check("Cluster and license")
def _():
    st, d = L.es("GET", "/_license")
    lic = d.get("license", {})
    st2, k = L.kb("GET", "/api/status", space="default")
    ok = lic.get("status") == "active" and st2 == 200
    return ("PASS" if ok else "FAIL"), f"Kibana {k.get('version', {}).get('number')}, license {lic.get('type')} {lic.get('status')} to {str(lic.get('expiry_date'))[:10]}"


@check("Space")
def _():
    st, d = L.kb("GET", f"/api/spaces/space/{L.SPACE}", space="default")
    return ("PASS" if st == 200 else "FAIL"), "ok" if st == 200 else "missing → deploy.py space"


@check("Package installed")
def _():
    v = manifest_version()
    st, d = L.kb("GET", f"/api/fleet/epm/packages/shirudo/{v}", space="default", headers={"elastic-api-version": "2023-10-31"})
    item = d.get("item", {}) if isinstance(d, dict) else {}
    return ("PASS" if item.get("status") == "installed" else "FAIL"), f"shirudo {v}: {item.get('status', 'not found')}" + \
        ("" if item.get("status") == "installed" else " → python3 install_package.py")


@check("Templates and pipelines")
def _():
    v = manifest_version()
    st, t = L.es("GET", "/_index_template/logs-shirudo.*")
    st2, p = L.es("GET", f"/_ingest/pipeline/logs-shirudo.*-{v}")
    nt, npipe = len(t.get("index_templates", [])), len(p) if isinstance(p, dict) else 0
    return ("PASS" if nt == len(STREAMS) and npipe == len(STREAMS) else "FAIL"), f"{nt} templates, {npipe} pipelines (expect {len(STREAMS)} each)"


@check("Rules: packaged, current, enabled, healthy")
def _():
    want = {}
    for f in (ROOT / "package/shirudo/kibana/security_rule").glob("shirudo-*.json"):
        at = json.loads(f.read_text())["attributes"]
        want[at["rule_id"]] = at["version"]
    st, d = L.kb("GET", "/api/detection_engine/rules/_find?per_page=500")
    rules = d.get("data", [])
    have = {r["rule_id"]: r for r in rules if r.get("rule_id") in want}
    missing = [k for k in want if k not in have]
    stale = [k for k, r in have.items() if r.get("version", 0) < want[k]]
    off = [k for k, r in have.items() if not r.get("enabled")]
    custom = [k for k, r in have.items() if not r.get("immutable")]
    bad = [k for k, r in have.items() if (r.get("execution_summary", {}).get("last_execution", {}).get("status") or "succeeded") not in ("succeeded", "going to run")]
    twins = [r["rule_id"] for r in rules if r.get("rule_id", "").startswith("shi-") and r.get("enabled")]
    fix = []
    if missing or stale or off:
        fix.append("python3 deploy.py rules")
    lvl = "FAIL" if (missing or off) else ("WARN" if (stale or bad or custom or twins) else "PASS")
    detail = f"{len(have)}/{len(want)} packaged rules installed"
    for label, xs in (("missing", missing), ("outdated", stale), ("disabled", off), ("customized/not prebuilt", custom), ("failing", bad), ("old enabled twins (shi-*, double alerts)", twins)):
        if xs:
            detail += f"; {label}: {xs[:3]}"
    return lvl, detail + (f" -> {fix[0]}" if fix else "")


@check("Dashboards")
def _():
    st, d = L.kb("GET", "/api/saved_objects/_find?type=dashboard&per_page=50")
    titles = [o["attributes"]["title"] for o in d.get("saved_objects", [])]
    need = ["Shirudo — Host trust", "Shirudo — Activity", "Shirudo — CVE exposure"]
    miss = [n for n in need if n not in titles]
    return ("PASS" if not miss else "FAIL"), "present" if not miss else f"missing {miss} → deploy.py package (the dashboards ship in the Fleet package)"


@check("Isolation: no rule outside this space reads logs-shirudo.*")
def _():
    st, sp = L.kb("GET", "/api/spaces/space", space="default")
    hits = []
    for s in sp:
        if s["id"] == L.SPACE:
            continue
        pre = "" if s["id"] == "default" else f"/s/{s['id']}"
        st, r = L.kb("GET", f"{pre}/api/detection_engine/rules/_find?per_page=200&filter=alert.attributes.enabled:true", space="default")
        for ru in r.get("data", []):
            for pat in ru.get("index") or []:
                if any(fnmatch.fnmatch(f"logs-shirudo.{x}-default", pat.split(":")[-1]) for x in STREAMS):
                    hits.append((s["id"], ru["name"]))
    return ("PASS" if not hits else "FAIL"), "clean" if not hits else f"{hits[:3]}"


@check("Collector running")
def _():
    pid = ROOT / "logs" / "collector.pid"
    try:
        import os
        os.kill(int(pid.read_text()), 0)
        return "PASS", f"pid {pid.read_text().strip()}"
    except Exception:  # noqa: BLE001
        return "WARN", "not running → python3 collector.py start --namespace <ns>"


@check("Data fresh")
def _():
    old = []
    for s in ("health", "process"):
        try:
            _, rows = L.esql(f"FROM logs-shirudo.{s}-* | STATS latest = MAX(@timestamp) | EVAL age = DATE_DIFF(\"minute\", latest, NOW())")
        except RuntimeError:
            old.append(f"{s}: no data")
            continue
        age = rows[0][1] if rows and rows[0][1] is not None else None
        if age is None or age > FRESH_MIN:
            old.append(f"{s}: {age} min old")
    return ("PASS" if not old else "WARN"), "within %d min" % FRESH_MIN if not old else "; ".join(old) + " → sim.py heartbeat / start the target"


@check("Session View returns a tree")
def _():
    st, d = L.es("POST", "/logs-shirudo.process-*/_search", {"size": 1, "sort": [{"@timestamp": "desc"}],
                 "query": {"bool": {"filter": [{"term": {"event.action": "exec"}}, {"term": {"process.entry_leader.same_as_process": True}}]}},
                 "_source": ["process.entity_id", "process.start"]})
    hits = d.get("hits", {}).get("hits", [])
    if not hits:
        return "WARN", "no session in the data yet"
    p = hits[0]["_source"]["process"]
    q = urllib.parse.urlencode({"index": hits[0]["_index"], "sessionEntityId": p["entity_id"], "sessionStartTime": p["start"]})
    st, out = L.kb("GET", "/internal/session_view/process_events?" + q, internal=True)
    n = out.get("total", 0) if isinstance(out, dict) else 0
    return ("PASS" if st == 200 and n > 1 else "FAIL"), f"HTTP {st}, {n} events in the newest session"


@check("CVE exposure: job running, advisory data current")
def _():
    try:
        _, rows = L.esql('FROM logs-shirudo.exposure-default | STATS latest = MAX(@timestamp), adv = MAX(shirudo.exposure.advisory_fetched) '
                         '| EVAL age = DATE_DIFF("minute", latest, NOW()), adv_h = DATE_DIFF("hour", adv, NOW())')
    except RuntimeError:
        return "FAIL", "no exposure documents → python3 exposure.py (and scripts/jobs.sh start to keep it running)"
    if not rows or rows[0][0] is None:
        return "FAIL", "no exposure documents → python3 exposure.py"
    age, adv_h = rows[0][2], rows[0][3]
    bad = []
    if age is None or age > 10:
        bad.append(f"last run {age} min ago → scripts/jobs.sh start")
    if adv_h is None or adv_h > 48:
        bad.append(f"advisory data {adv_h} h old → python3 advisories.py --force")
    return ("PASS" if not bad else "WARN"), (f"last run {age} min ago, advisories {adv_h} h old" if not bad else "; ".join(bad))


@check("Shield inventory verifies against the keepalive on every reporting real host")
def _():
    try:
        _, rows = L.esql('FROM logs-shirudo.exposure-default | STATS v = LAST(shirudo.exposure.inventory.verified, @timestamp), '
                         'ha = LAST(shirudo.exposure.health.age_s, @timestamp) BY host.name | WHERE ha < 300')
    except RuntimeError:
        return "WARN", "no exposure data yet"
    if not rows:
        return "WARN", "no real host is reporting"
    bad = [r[2] for r in rows if r[0] is not True]
    return ("PASS" if not bad else "WARN"), (f"{len(rows)} host(s) verified" if not bad else f"not verified: {bad} → scripts/inventory_install.sh on the target; compare set_sha256")


@check("Open alerts")
def _():
    st, d = L.es("POST", f"/.alerts-security.alerts-{L.SPACE}/_count", {"query": {"term": {"kibana.alert.workflow_status": "open"}}})
    n = d.get("count", 0) if st == 200 else 0
    return ("PASS" if n == 0 else "WARN"), f"{n} open" + ("" if n == 0 else " → python3 verify.py cleanup --yes before a demo")


def main():
    w = max(len(n) for _, n, _ in results)
    for lvl, name, detail in results:
        print(f"{'✅' if lvl == 'PASS' else '⚠️ ' if lvl == 'WARN' else '❌'} {name:<{w}}  {detail}")
    fails = sum(1 for l, _, _ in results if l == "FAIL")
    print(f"\n{sum(1 for l, _, _ in results if l == 'PASS')}/{len(results)} PASS, {sum(1 for l, _, _ in results if l == 'WARN')} WARN, {fails} FAIL")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
