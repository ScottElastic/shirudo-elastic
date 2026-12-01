#!/usr/bin/env python3
"""Status and cleanup for the Shirudo project (our objects only).

  verify.py status                  open alerts by rule, documents per stream
  verify.py orphans                 open alerts whose source index no longer exists (Session View 404s for these)
  verify.py cleanup [--yes] [--all] close the alerts of the SIMULATION hosts, then delete the sim/test data streams.
                                    --all also closes alerts of real hosts. Without --yes it only prints the plan.
Order matters: alerts point at their source events by index. Deleting a stream first leaves open alerts whose Session View
cannot load. Rules, dashboards and the package stay.
"""
import sys

import demolib as L

STREAMS = ("health", "process", "block", "exec", "network", "dns", "privilege", "file", "upatch", "validation", "exposure")
NAMESPACES = ("sim", "test")
SIM_HOSTS = ("shirudo-sim-1", "shirudo-sim-2", "shirudo-replay") + tuple(f"shirudo-sim-{n}" for n in ("web1", "web2", "db1", "lab2", "edge1", "old1", "drift1", "fresh1", "odd1"))   # sim_fleet.py
ALERTS = f"/.alerts-security.alerts-{L.SPACE}"


def open_alerts_query(hosts=None):
    f = [{"term": {"kibana.alert.workflow_status": "open"}}]
    if hosts:
        f.append({"terms": {"host.name": list(hosts)}})
    return {"bool": {"filter": f}}


def status():
    st, d = L.es("POST", ALERTS + "/_search", {"size": 0, "query": open_alerts_query(),
                 "aggs": {"r": {"terms": {"field": "kibana.alert.rule.name", "size": 40}}}})
    print("open alerts:", d.get("hits", {}).get("total", {}).get("value", 0) if st == 200 else f"(HTTP {st})")
    for b in d.get("aggregations", {}).get("r", {}).get("buckets", []):
        print(f"  {b['doc_count']:4d}  {b['key']}")
    print("documents:")
    for s in STREAMS:
        st, c = L.es("POST", f"/logs-shirudo.{s}-*/_count")
        print(f"  {s:10s} {c.get('count', '-') if st == 200 else '-'}")


def orphans():
    """Open alerts whose source index is gone. Returns [(index, count)]."""
    st, d = L.es("POST", ALERTS + "/_search", {"size": 0, "query": open_alerts_query(),
                 "aggs": {"i": {"terms": {"field": "kibana.alert.ancestors.index", "size": 200}}}})
    out = []
    for b in d.get("aggregations", {}).get("i", {}).get("buckets", []):
        if L.es("HEAD", f"/{b['key']}")[0] != 200:
            out.append((b["key"], b["doc_count"]))
    return out


def cmd_orphans():
    o = orphans()
    print("open alerts with a missing source index:", sum(n for _, n in o))
    for idx, n in o:
        print(f"  {n:3d}  {idx}")


def close(hosts):
    st, d = L.kb("POST", "/api/detection_engine/signals/status", {"query": open_alerts_query(hosts), "status": "closed"})
    return st, d.get("updated", d.get("message", ""))


def cleanup(yes, everything):
    hosts = None if everything else SIM_HOSTS
    plan = [f"logs-shirudo.{s}-{ns}" for s in STREAMS for ns in NAMESPACES]
    print("1. close open alerts of", "ALL hosts" if everything else f"simulation hosts {SIM_HOSTS} (real hosts stay open)")
    print("2. delete data streams:", ", ".join(plan))
    if not yes:
        print("(dry run; pass --yes)")
        return
    print("closed alerts:", close(hosts))
    for ds in plan:
        if L.es("DELETE", f"/_data_stream/{ds}")[0] == 200:
            print("deleted", ds)
    left = orphans()
    print("orphaned open alerts after cleanup:", sum(n for _, n in left))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        status()
    elif cmd == "orphans":
        cmd_orphans()
    elif cmd == "cleanup":
        cleanup("--yes" in sys.argv, "--all" in sys.argv)
    else:
        sys.exit(__doc__)
