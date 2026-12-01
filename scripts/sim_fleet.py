#!/usr/bin/env python3
"""A small simulated fleet for the CVE exposure dashboard: hosts named shirudo-sim-* that cover the verdict ladder.

The lab target's kernel is outside every NVD range for the CVEs we shield, so it can only ever read `not_affected`. These hosts report
affected kernels with different shields, health and evidence, through the real collector, pipelines and exposure job (namespace sim).
Nothing here is real: the names say so, and the data goes to logs-shirudo.*-sim only.

  sim_fleet.py             post one round (keepalive + inventory per host) and write the validation results
  sim_fleet.py --loop 60   keep the hosts reporting every 60 s (stop with ctrl-c)
  sim_fleet.py --exposure  also run exposure.py --namespace sim afterwards
  sim_fleet.py --clean     close their alerts, then delete their documents (verify.py cleanup --yes does the alerts too)
Needs the test collector:  collector.py start --name sim --namespace sim --listen 127.0.0.1:4319
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

import demolib as L
import exposure as X
import shirudo_fixtures as F

PORT = int(os.environ.get("SIM_PORT", "4319"))
CVE = "CVE-2026-31431"
BLOCK, SPLICE, SANDBOX = "cve-2026-31431-af-alg-block", "cve-2026-31431-alg-splice-block", "app-sandbox"
BASE = ["kernel-obs-lineage"]

# name, kernel, verdict, loaded upatches, keepalive age in s, validation (result, days ago, shield_state) or None, what it is there to show
FLEET = [
    ("shirudo-sim-web1", "6.12.40", "ok", BASE + [BLOCK, SANDBOX], 0, ("BLOCKED", 1, "loaded"), "blocker loaded and the reproducer was refused; sandbox on the PHP CVEs"),
    ("shirudo-sim-web2", "6.12.40", "ok", BASE + [SPLICE], 0, None, "blocker loaded, never validated"),
    ("shirudo-sim-db1", "6.12.40", "ok", BASE, 0, None, "affected kernel, nothing loaded: exposed, and the CVE is on the KEV list"),
    ("shirudo-sim-lab2", "6.12.40", "ok", BASE + [BLOCK], 0, ("BROKEN", 0.2, "loaded"), "the reproducer got through a loaded blocker"),
    ("shirudo-sim-edge1", "6.18.5", "tampered", BASE + [BLOCK], 0, None, "a shield on a host that reports tampering"),
    ("shirudo-sim-old1", "6.12.40", "ok", BASE + [BLOCK], 1500, None, "stopped reporting 25 minutes ago"),
    ("shirudo-sim-drift1", "6.12.40", "ok", BASE, 0, None, "the inventory lists a blocker the keepalive's digest does not cover (drift)"),
    ("shirudo-sim-odd1", "6.12.40", "ok", BASE + [BLOCK], 0, ("SAFE", 0.003, "loaded"), "a blocker is loaded but the reproducer printed SAFE, not BLOCKED"),
    ("shirudo-sim-fresh1", "6.12.40", "ok", BASE + [BLOCK], 0, ("BROKEN", 3, "none"), "exploitable before the shield, no run since loading it"),
]


def entries(names):
    return [{"name": n, "type": "load", "payload_type": "bpf", "loaded": True, "archived": True,
             "payload_sha256": hashlib.sha256(n.encode()).hexdigest()} for n in names]


def post(req):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/logs", data=json.dumps(req).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as x:
        return x.status


def round_(write_validations=True):
    now = datetime.now(timezone.utc)
    vals = []
    for name, kernel, verdict, loaded, age, val, _ in FLEET:
        t = time.time() - age
        inv = entries(loaded)
        digest = X.set_digest(inv if name != "shirudo-sim-drift1" else inv)
        shown = inv + (entries([BLOCK]) if name == "shirudo-sim-drift1" else [])     # drift: the list says more than the keepalive's digest covers
        body = F.keepalive_body(boot_id=f"sim-{name}-boot", kernel=kernel, verdict=verdict, cond=5461 | (3 << 2) if verdict == "tampered" else 5461,
                                count=len(loaded), set_sha256=digest)
        post(F.otlp_keepalive(name, body, t, verdict=verdict))
        post(F.otlp_inventory(name, F.inventory_body(shown), t))
        if val and write_validations:
            result, days, state = val
            shields = loaded if state == "loaded" else [n for n in loaded if n not in (BLOCK, SPLICE)]
            at = now - timedelta(days=days)
            vals.append({"@timestamp": at.isoformat(timespec="seconds"),
                         "event": {"kind": "event", "category": ["vulnerability"], "type": ["info"], "action": "cve_validation", "provider": "shirudo-validate",
                                   "dataset": "shirudo.validation", "outcome": "success" if result in ("BLOCKED", "SAFE") else "failure"},
                         "host": {"name": name, "os": {"kernel": kernel}}, "vulnerability": {"id": CVE},
                         "shirudo": {"validation": {"run_id": at.strftime("%Y%m%dT%H%M%SZ"), "tool": "cve-2026-31431-repro", "result": result,
                                                    "expected": "BLOCKED" if state == "loaded" else "BROKEN", "met_expectation": result == ("BLOCKED" if state == "loaded" else "BROKEN"),
                                                    "shield_state": state, "shields_loaded": shields, "set_sha256": X.set_digest(entries(shields)),
                                                    "canary": True, "duration_ms": 240, "restored": True, "output": result + "  (simulated)"}}})
    if vals:
        stream = "logs-shirudo.validation-sim"
        L.es("POST", f"/{stream}/_delete_by_query?refresh=true&conflicts=proceed", {"query": {"terms": {"host.name": [f[0] for f in FLEET]}}})   # idempotent
        L.bulk_create(stream, [{**v, **L.stream_fields(stream)} for v in vals])
    return len(FLEET), len(vals)


def clean():
    import verify
    hosts = [f[0] for f in FLEET]
    for attempt in (1, 2):
        print(f"close alerts of the simulated fleet, pass {attempt}:", verify.close(hosts))
        time.sleep(75)
    print("final close:", verify.close(hosts))
    for s in ("health", "upatch", "validation", "exposure"):
        print("delete", s, L.es("DELETE", f"/_data_stream/logs-shirudo.{s}-sim")[0])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--loop", type=int, default=0)
    ap.add_argument("--exposure", action="store_true")
    ap.add_argument("--clean", action="store_true")
    a = ap.parse_args()
    if a.clean:
        return clean()
    first = True
    while True:
        n, v = round_(write_validations=first)
        print(f"posted keepalive + inventory for {n} simulated hosts" + (f", wrote {v} validation results" if first else ""))
        first = False
        if a.exposure:
            time.sleep(12)
            X.run_once(L, "sim")
        if not a.loop:
            break
        time.sleep(a.loop)


if __name__ == "__main__":
    main()
