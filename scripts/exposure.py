#!/usr/bin/env python3
"""CVE exposure: one document per host x CVE, joining three things and saying only what they support.

  advisories   NVD (affected kernel ranges, CVSS), CISA KEV, EPSS          data/advisories.json (advisories.py)
  the host     latest keepalive (kernel, Shirudo's own verdict, set digest) + the upatch inventory
  evidence     reproducer runs on canary hosts                              logs-shirudo.validation-*

Writes logs-shirudo.exposure-<namespace>. The verdict is never "safe". The ladder, most urgent first:

  shield_failing      a reproducer got through while a blocker for the CVE was loaded
  exposed             the kernel is in the advisory's range (or a baseline reproducer worked) and nothing that prevents it is loaded
  shield_untrusted    a shield is loaded but Shirudo reports its own integrity as not ok
  unknown             cannot tell (host silent, inventory not verifiable, no software inventory for an application CVE)
  monitored_only      only a detector is loaded: it counts attempts, it does not stop them
  impact_reduced      a sandbox is loaded: the attacker's code runs, but boxed in
  mitigated           a blocker is loaded and the host is healthy; no reproducer run confirms it here
  mitigated_verified  as above, and a reproducer run with the blocker loaded was refused (BLOCKED)
  not_affected        the kernel is outside the advisory's ranges and no run contradicts that

Shielded is not patched. Everything the host says about itself is self-reported until the TPM quote is verified.

  exposure.py                  one run, namespace default
  exposure.py --namespace sim  the simulated hosts
  exposure.py --loop 300       every five minutes
  exposure.py --dry-run        print the documents, write nothing
"""
import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import advisories as ADV

DATA = Path(__file__).resolve().parent / "data"

RANK = {"shield_failing": 1, "exposed": 2, "shield_untrusted": 3, "unknown": 4, "monitored_only": 5,
        "impact_reduced": 6, "mitigated": 7, "mitigated_verified": 8, "not_affected": 9}
CLASS_ORDER = ("blocker", "sandbox", "detector")        # strongest first

CFG = {"health_max_age_s": 300,         # a host whose keepalive is older than this is not reporting
       "inventory_max_age_s": 900,      # exporter runs every few minutes; older and its list may no longer be true
       "validation_max_age_d": 7,       # a reproducer result stops counting after a week
       "advisory_max_age_h": 48}

EMPTY_SET = hashlib.sha256(b"").hexdigest()


def kv(s):
    return ADV.kv(s) if s else None


def in_ranges(v, ranges):
    for lo, hi in ranges:
        lo = tuple(lo)
        if v >= lo and (hi is None or v < tuple(hi)):
            return lo, hi
    return None


def set_digest(loaded):
    """util/chain.c: SHA256 of the name-sorted listing '[java ]<payload sha256> <name>\\n' over the loaded upatches."""
    ups = sorted(loaded, key=lambda u: u["name"].encode())
    return hashlib.sha256("".join(("java " if u.get("type") == "java" else "") + u["payload_sha256"] + " " + u["name"] + "\n"
                                  for u in ups).encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ the decision
def applicability(kernel, adv):
    v = kv(kernel)
    rng = adv.get("kernel_ranges") or []
    if v is None:
        return "unknown", "the host reported no kernel release"
    if not rng:
        return "unknown", "the advisory lists no kernel ranges: applicability needs a software inventory this host does not send"
    hit = in_ranges(v, rng)
    if hit:
        lo, hi = hit
        return "affected", f"kernel {kernel} is inside NVD's range {'.'.join(map(str, lo))} to {'.'.join(map(str, hi)) if hi else 'open'}"
    return "not_affected", f"kernel {kernel} is outside all {len(rng)} affected ranges NVD lists"


def shield_states(host, inv, shields, cve):
    """State of every catalogue shield that claims `cve` on this host: loaded, not_loaded, excluded, identity_mismatch or unknown."""
    out = []
    for s in shields:
        if cve not in s["cves"]:
            continue
        sel = s.get("selector") or {}
        prefixes = sel.get("kernel_release_prefix")
        if prefixes and host.get("kernel") and not any(host["kernel"].startswith(p) for p in prefixes):
            out.append((s, "excluded", f"selector wants kernel {'/'.join(prefixes)}"))
            continue
        if inv is None or not inv["usable"]:
            out.append((s, "unknown", inv["why"] if inv else "no inventory"))
            continue
        hits = [u for u in inv["loaded"] if u["name"] == s["upatch"]]
        if not hits:
            out.append((s, "not_loaded", ""))
            continue
        pin = s.get("payload_sha256")
        if pin and hits[0].get("payload_sha256") not in pin:
            out.append((s, "identity_mismatch", "a upatch of that name is loaded but its payload hash is not the catalogue's"))
            continue
        out.append((s, "loaded", "payload_matched" if pin else "name_only"))
    return out


def assess(host, inv, validations, shields, adv, now, cfg=CFG):
    """Pure function: everything it needs is in the arguments. Returns the exposure facts for one host x CVE."""
    cve = adv["id"]
    caveats = []
    app, app_basis = applicability(host.get("kernel"), adv)
    states = shield_states(host, inv, shields, cve)
    claimed = [s for s, _, _ in states]
    loaded = [(s, why) for s, st, why in states if st == "loaded"]
    loaded_classes = [c for c in CLASS_ORDER if any(s["class"] == c for s, _ in loaded)]
    counted_blockers = {s["upatch"] for s, _ in loaded if s["class"] == "blocker"}
    claimed_classes = [c for c in CLASS_ORDER if any(s["class"] == c for s in claimed)]
    protection = (loaded_classes or claimed_classes or ["none"])[0]
    st_set = {st for _, st, _ in states}
    if loaded:
        pstate = "loaded"
    elif "unknown" in st_set:
        pstate = "unknown"
    elif "identity_mismatch" in st_set:
        pstate = "identity_mismatch"
    elif st_set == {"excluded"}:
        pstate = "excluded"
    elif claimed:
        pstate = "not_loaded"
    else:
        pstate = "none"
    identity = ("payload_matched" if loaded and all(w == "payload_matched" for _, w in loaded) else "name_only") if loaded else None

    # evidence: only reproducer runs on the same kernel count, and only fresh ones
    horizon = now - timedelta(days=cfg["validation_max_age_d"])
    mine = sorted((v for v in validations if v["cve"] == cve and v.get("kernel") == host.get("kernel")), key=lambda v: v["at"], reverse=True)
    if any(v["cve"] == cve and v.get("kernel") != host.get("kernel") for v in validations):
        caveats.append("kernel_changed_since_validation")
    fresh = [v for v in mine if v["at"] >= horizon]
    if mine and not fresh:
        caveats.append("validation_stale")
    with_shield = next((v for v in fresh if v["shield_state"] == "loaded" and counted_blockers & set(v.get("shields_loaded", []))), None)
    baseline = next((v for v in fresh if v["shield_state"] == "none"), None)
    shown = with_shield or (fresh[0] if fresh else (mine[0] if mine else None))
    if with_shield and not with_shield.get("met_expectation", True) and with_shield["result"] != "BROKEN":
        caveats.append("validation_unexpected_result")

    h_age = host.get("health_age_s")
    h_ok = host.get("health_verdict") == "ok"
    silent = h_age is None or h_age > cfg["health_max_age_s"]

    def out(verdict, reason, residual):
        return {"verdict": verdict, "rank": RANK[verdict], "reason": reason, "residual_risk": residual,
                "applicability": app, "applicability_basis": app_basis, "protection": protection, "protection_state": pstate,
                "shields": sorted(s["upatch"] for s, _ in loaded), "shields_claimed": sorted(s["upatch"] for s in claimed),
                "shield_identity": identity, "evidence": (shown["result"].lower() if shown else "none"),
                "evidence_at": shown["at"].isoformat() if shown else None, "evidence_shield_state": shown["shield_state"] if shown else None,
                "evidence_tool": shown.get("tool") if shown else None, "caveats": sorted(set(caveats)), "trust": "self_reported"}

    if with_shield and with_shield["result"] == "BROKEN":
        return out("shield_failing", f"the reproducer got through on {with_shield['at']:%Y-%m-%d %H:%M} with {', '.join(sorted(counted_blockers))} loaded",
                   "The blocker did not stop the exploit on this host. Treat the host as exploitable until it is patched.")
    if baseline and baseline["result"] == "BROKEN" and not counted_blockers:
        return out("exposed", f"the reproducer worked on {baseline['at']:%Y-%m-%d %H:%M} and no blocker is loaded",
                   "Demonstrated exploitable. Version ranges do not matter once the reproducer has worked.")
    if silent:
        why = "no keepalive has arrived" if h_age is None else f"the last keepalive is {int(h_age)} s old"
        return out("unknown", f"the host is not reporting ({why}); what it had loaded cannot be confirmed",
                   "A silent host may have lost its shields. It is not assumed protected.")
    if app == "not_affected":
        extra = ""
        if counted_blockers and with_shield and with_shield["result"] == "BLOCKED":
            extra = f" A blocker is also loaded and the reproducer was refused ({with_shield['at']:%Y-%m-%d}): defence in depth."
        elif fresh and shown and shown["result"] == "SAFE":
            extra = f" A reproducer run agrees (SAFE, {shown['at']:%Y-%m-%d})."
        return out("not_affected", app_basis + "." + extra,
                   "Version ranges are upstream facts. A vendor kernel can differ; the reproducer is the check.")
    if loaded and not h_ok:
        return out("shield_untrusted", f"{', '.join(s['upatch'] for s, _ in loaded)} is loaded but Shirudo reports itself {host.get('health_verdict')}",
                   "A shield on a host that reports tampering or a detached LSM cannot be relied on.")
    if "blocker" in loaded_classes:
        if with_shield and with_shield["result"] == "BLOCKED":
            return out("mitigated_verified", f"{', '.join(sorted(counted_blockers))} is loaded and the reproducer was refused on {with_shield['at']:%Y-%m-%d %H:%M}",
                       "The exploit primitive is refused on this host. The kernel is still unpatched, and a blocker covers only the paths it names.")
        if baseline and baseline["result"] == "BROKEN":
            caveats.append("baseline_broken_unverified_shield")
        note = " The last reproducer without the shield worked; none has run since." if "baseline_broken_unverified_shield" in caveats else ""
        return out("mitigated", f"{', '.join(sorted(counted_blockers))} is loaded and the host is healthy; no reproducer confirms it here.{note}",
                   "Claimed, not demonstrated. Run validate_cve.py on a canary host of the same build.")
    if "sandbox" in loaded_classes:
        return out("impact_reduced", f"{', '.join(sorted(s['upatch'] for s, _ in loaded if s['class'] == 'sandbox'))} limits what a compromised application can do",
                   "The vulnerability is still reachable and the attacker's code still runs; patch the application.")
    if "detector" in loaded_classes:
        return out("monitored_only", f"only a detector is loaded ({', '.join(sorted(s['upatch'] for s, _ in loaded))}): attempts are counted, not stopped",
                   "Nothing prevents the exploit. The detector's predicate is source-derived and unvalidated.")
    # nothing that matters is loaded
    if pstate == "unknown":
        return out("unknown", f"the shield inventory cannot be relied on ({'; '.join(sorted({w for _, st, w in states if st == 'unknown'}))})",
                   "Unverifiable inventory: no claim either way.")
    if app == "affected":
        why = {"excluded": "its selector excludes this host", "identity_mismatch": "the loaded upatch is not the catalogue's build",
               "not_loaded": "it is not loaded", "none": "the catalogue holds no shield for it"}[pstate]
        who = f"{', '.join(sorted(s['upatch'] for s in claimed))}: " if claimed else ""
        return out("exposed", f"{app_basis}; {who}{why}", "Unpatched and unshielded. The range match is by version: a vendor kernel may carry a backport, and kconfig is not checked.")
    return out("unknown", f"{app_basis}" + (f"; {', '.join(sorted(s['upatch'] for s in claimed))} exists but is not loaded" if claimed else ""),
               "Not shown to be affected and not shown to be safe.")


# ------------------------------------------------------------------------------------------------ loading from ES
def iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def get_path(d, path):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def load_hosts(L, ns, now):
    st, d = L.es("POST", f"/logs-shirudo.health-{ns}/_search", {
        "size": 200, "_source": ["@timestamp", "host.name", "host.os.kernel", "shirudo.health.verdict", "shirudo.upatches.count", "shirudo.upatches.set_sha256"],
        "query": {"range": {"@timestamp": {"gte": "now-24h"}}}, "collapse": {"field": "host.name"}, "sort": [{"@timestamp": "desc"}]})
    if st != 200:
        sys.exit(f"cannot read health: HTTP {st} {str(d)[:200]}")
    hosts = []
    for h in d["hits"]["hits"]:
        s = h["_source"]
        t = iso(s["@timestamp"])
        hosts.append({"name": get_path(s, "host.name"), "kernel": get_path(s, "host.os.kernel"), "health_verdict": get_path(s, "shirudo.health.verdict"),
                      "health_age_s": (now - t).total_seconds(), "upatches_count": get_path(s, "shirudo.upatches.count"),
                      "set_sha256": get_path(s, "shirudo.upatches.set_sha256")})
    return hosts


def load_inventory(L, ns, host, now, cfg=CFG):
    """Newest inventory run of the host (all docs share one timestamp), checked against the keepalive's set digest."""
    st, d = L.es("POST", f"/logs-shirudo.upatch-{ns}/_search", {
        "size": 1, "_source": ["@timestamp"], "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": [{"term": {"host.name": host["name"]}}, {"range": {"@timestamp": {"gte": "now-24h"}}}]}}})
    hits = d.get("hits", {}).get("hits", []) if st == 200 else []
    if not hits:
        # no run in 24 h: an empty set is still provable from the keepalive
        if host.get("upatches_count") == 0 and host.get("set_sha256") == EMPTY_SET:
            return {"usable": True, "loaded": [], "age_s": host["health_age_s"], "verified": True, "why": ""}
        return {"usable": False, "loaded": [], "age_s": None, "verified": False, "why": "no inventory run in 24 h"}
    ts = hits[0]["_source"]["@timestamp"]
    st, d = L.es("POST", f"/logs-shirudo.upatch-{ns}/_search", {
        "size": 200, "_source": ["shirudo.upatch", "file.hash.sha256"],
        "query": {"bool": {"filter": [{"term": {"host.name": host["name"]}}, {"term": {"@timestamp": ts}}]}}})
    loaded = []
    for h in d["hits"]["hits"]:
        s = h["_source"]
        u = s.get("shirudo", {}).get("upatch", {})
        if u.get("loaded"):
            loaded.append({"name": u["name"], "type": u.get("type", "load"), "payload_sha256": s.get("file", {}).get("hash", {}).get("sha256", "")})
    age = (now - iso(ts)).total_seconds()
    verified = host.get("set_sha256") == set_digest(loaded)
    why = ""
    if age > cfg["inventory_max_age_s"]:
        why = f"the inventory is {int(age)} s old"
    elif not verified:
        why = "the inventory's digest does not match the keepalive's set_sha256 (the host changed what it has loaded, or the exporter is wrong)"
    return {"usable": not why, "loaded": loaded, "age_s": age, "verified": verified, "why": why}


def load_validations(L, ns, host):
    st, d = L.es("POST", f"/logs-shirudo.validation-{ns}/_search", {
        "size": 300, "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": [{"term": {"host.name": host["name"]}}, {"range": {"@timestamp": {"gte": "now-30d"}}}]}}})
    out = []
    for h in (d.get("hits", {}).get("hits", []) if st == 200 else []):
        s = h["_source"]
        v = s.get("shirudo", {}).get("validation", {})
        out.append({"cve": get_path(s, "vulnerability.id"), "at": iso(s["@timestamp"]), "tool": v.get("tool"), "result": v.get("result", "ERROR"),
                    "shield_state": v.get("shield_state", "none"), "shields_loaded": v.get("shields_loaded") if isinstance(v.get("shields_loaded"), list)
                    else ([v["shields_loaded"]] if v.get("shields_loaded") else []), "kernel": get_path(s, "host.os.kernel"),
                    "met_expectation": v.get("met_expectation", True)})
    return out


def to_doc(host, inv, adv, res, run_id, now, advisory_fetched):
    cvss = adv.get("cvss") or {}
    kev, epss = adv.get("kev") or {}, adv.get("epss") or {}
    ex = {"run_id": run_id, "verdict": res["verdict"], "rank": res["rank"], "reason": res["reason"], "residual_risk": res["residual_risk"],
          "applicability": res["applicability"], "applicability_basis": res["applicability_basis"], "protection": res["protection"],
          "protection_state": res["protection_state"], "shields": res["shields"], "shields_claimed": res["shields_claimed"],
          "shield_identity": res["shield_identity"], "evidence": res["evidence"], "evidence_at": res["evidence_at"],
          "evidence_shield_state": res["evidence_shield_state"], "caveats": res["caveats"], "kev": bool(kev.get("listed")),
          "kev_added": kev.get("added"), "kev_due": kev.get("due"), "kev_ransomware": kev.get("ransomware"),
          "epss": epss.get("score"), "epss_percentile": epss.get("percentile"),
          "inventory": {"loaded": len(inv["loaded"]) if inv else None, "verified": bool(inv and inv["verified"]), "age_s": int(inv["age_s"]) if inv and inv["age_s"] is not None else None},
          "health": {"verdict": host.get("health_verdict"), "age_s": int(host["health_age_s"]) if host.get("health_age_s") is not None else None},
          "trust": res["trust"], "advisory_fetched": advisory_fetched}
    ex = {k: v for k, v in ex.items() if v not in (None, [])}
    return {"@timestamp": now.isoformat(timespec="seconds"), "event": {"kind": "state", "category": ["vulnerability"], "type": ["info"], "action": "cve_exposure",
                                                                         "provider": "shirudo-exposure", "dataset": "shirudo.exposure"},
            "host": {"name": host["name"], "os": {"kernel": host.get("kernel")}},
            "vulnerability": {"id": adv["id"], "score": {"base": cvss.get("base")}, "severity": cvss.get("severity"),
                              "description": (adv.get("description") or "")[:300], "reference": f"https://nvd.nist.gov/vuln/detail/{adv['id']}"},
            "shirudo": {"exposure": ex}}


def run_once(L, ns, dry=False):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    advs = ADV.load()
    shields = json.loads((DATA / "shields.json").read_text())
    cves = sorted({c for s in shields for c in s["cves"]})
    run_id = now.strftime("%Y%m%dT%H%M%SZ")
    stale = (now - iso(advs["fetched_at"])).total_seconds() / 3600 > CFG["advisory_max_age_h"]
    docs = []
    for host in load_hosts(L, ns, now):
        inv = load_inventory(L, ns, host, now)
        vals = load_validations(L, ns, host)
        for c in cves:
            adv = dict(advs["cves"][c])
            res = assess(host, inv, vals, shields, adv, now)
            if stale:
                res["caveats"] = sorted(set(res["caveats"] + ["advisory_data_stale"]))
            docs.append(to_doc(host, inv, adv, res, run_id, now, advs["fetched_at"]))
    if dry:
        for d in docs:
            e = d["shirudo"]["exposure"]
            print(f"{d['host']['name']:<18}{d['vulnerability']['id']:<17}{e['verdict']:<19}{e['evidence']:<9}{e['reason'][:110]}")
        return docs
    if docs:
        L.bulk_create(f"logs-shirudo.exposure-{ns}", [{**d, **L.stream_fields(f"logs-shirudo.exposure-{ns}")} for d in docs])
    counts = {}
    for d in docs:
        v = d["shirudo"]["exposure"]["verdict"]
        counts[v] = counts.get(v, 0) + 1
    print(f"{now.isoformat()} wrote {len(docs)} exposure docs ({len({d['host']['name'] for d in docs})} hosts x {len(cves)} CVEs): " +
          ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv_: RANK[kv_[0]])))
    return docs


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--namespace", default="default")
    ap.add_argument("--loop", type=int, default=0, help="seconds between runs; 0 = once")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    import demolib as L
    while True:
        run_once(L, a.namespace, a.dry_run)
        if not a.loop:
            break
        time.sleep(a.loop)


if __name__ == "__main__":
    main()
