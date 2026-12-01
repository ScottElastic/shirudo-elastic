#!/usr/bin/env python3
"""Ask Kibana's Session View route for the process tree of the newest session in a process stream.
  check_session_view.py [index]      default logs-shirudo.process-*
Prints the tree the Session View UI would draw from this data. Read-only."""
import sys
import urllib.parse

import demolib as L

index = sys.argv[1] if len(sys.argv) > 1 else "logs-shirudo.process-*"
st, d = L.es("POST", f"/{index}/_search", {"size": 1, "sort": [{"@timestamp": "desc"}],
             "query": {"bool": {"filter": [{"term": {"event.action": "exec"}}, {"term": {"process.entry_leader.same_as_process": True}}]}},
             "_source": ["process.entity_id", "process.start", "process.name", "host.name", "_index"]})
hits = d.get("hits", {}).get("hits", [])
if not hits:
    sys.exit("no entry-leader exec event found")
h = hits[0]
p = h["_source"]["process"]
print("session entry leader:", p["name"], p["entity_id"], "@", p["start"], "| index", h["_index"])
q = urllib.parse.urlencode({"index": h["_index"], "sessionEntityId": p["entity_id"], "sessionStartTime": p["start"]})
st, out = L.kb("GET", "/internal/session_view/process_events?" + q, internal=True)
print("session_view/process_events -> HTTP", st, "| total", out.get("total") if isinstance(out, dict) else None)
ev = out.get("events", []) if isinstance(out, dict) else []
by = {}
for e in ev:
    s = e.get("_source", e)
    pr = s["process"]
    by.setdefault(pr["entity_id"], {"name": pr.get("name"), "pid": pr["pid"], "parent": (pr.get("parent") or {}).get("entity_id"),
                                   "args": pr.get("command_line"), "actions": []})["actions"].append(s["event"]["action"])


def draw(eid, depth=0):
    n = by[eid]
    print("  " * depth + f"{n['name']}[{n['pid']}] {','.join(n['actions'])}" + (f"  $ {n['args']}" if n["args"] else ""))
    for k, v in by.items():
        if v["parent"] == eid:
            draw(k, depth + 1)


roots = [k for k, v in by.items() if v["parent"] not in by]
for r in roots:
    draw(r)
