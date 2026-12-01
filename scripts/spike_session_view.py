#!/usr/bin/env python3
"""Phase 0 spike: does Session View work from a non-Defend index on this cluster?

Writes one synthetic Linux session (sshd -> bash -> sudo -> curl, plus a short-lived child) as ECS process
events into a throwaway data stream, then asks Kibana's own Session View route for the tree.

  spike_session_view.py up      create data stream, index events, run a detection-free API check
  spike_session_view.py check   re-run the Session View API check only
  spike_session_view.py down    delete the data stream and template (ours only)

Credentials are read in place from project.json -> creds_file. Nothing is printed from them.
"""
import datetime as dt
import json
import sys
import urllib.parse

import demolib as L  # scaffold's stdlib Kibana/ES client

DS = "logs-shirudo_spike.process-default"
TPL = "shi-spike-process"
HOST = {"id": "shirudo-spike-host-1", "name": "shirudo-spike-1", "hostname": "shirudo-spike-1",
        "os": {"family": "debian", "name": "Ubuntu", "platform": "ubuntu", "kernel": "7.4.0-rc1-bpf-next+"},
        "architecture": "aarch64", "ip": ["10.0.0.5"]}


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def proc(eid, pid, name, exe, args, start, user, parent=None, **extra):
    p = {"entity_id": eid, "pid": pid, "name": name, "executable": exe, "args": args,
         "command_line": " ".join(args), "working_directory": "/root", "start": iso(start),
         "user": {"id": str(user[0]), "name": user[1]}, "group": {"id": str(user[0]), "name": user[1]}}
    p.update(extra)
    return p


def build(now):
    t0 = now - dt.timedelta(minutes=3)
    T = lambda s: t0 + dt.timedelta(seconds=s)  # noqa: E731
    sshd = proc("sp-sshd", 900, "sshd", "/usr/sbin/sshd", ["sshd: scott [priv]"], T(0), (0, "root"))
    sshd["entry_meta"] = {"type": "sshd"}
    sess = proc("sp-bash", 1201, "bash", "/usr/bin/bash", ["-bash"], T(5), (1000, "scott"), interactive=True)
    sudo = proc("sp-sudo", 1230, "sudo", "/usr/bin/sudo", ["sudo", "curl", "http://169.254.169.254/"], T(20), (0, "root"))
    curl = proc("sp-curl", 1231, "curl", "/usr/bin/curl", ["curl", "http://169.254.169.254/"], T(21), (0, "root"))
    ls = proc("sp-ls", 1240, "ls", "/usr/bin/ls", ["ls", "-la"], T(40), (1000, "scott"))

    def leader(p, same=False):
        d = {k: p[k] for k in ("entity_id", "pid", "name", "executable", "args", "start", "user")}
        d["same_as_process"] = same
        return d

    entry = leader(sshd)
    entry["entry_meta"] = {"type": "sshd"}
    entry["interactive"] = False
    tty = {"char_device": {"major": 136, "minor": 0}}
    docs = []

    def ev(p, action, t, parent, same_entry=False, same_sess=False, type_="start", exit_code=None):
        pr = dict(p)
        pr["interactive"] = bool(p.get("interactive", p["name"] in ("bash", "curl", "sudo", "ls")))
        pr["tty"] = tty if pr["interactive"] else {}
        pr["parent"] = leader(parent)
        pr["entry_leader"] = dict(entry, same_as_process=same_entry)
        pr["session_leader"] = leader(sess, same_sess)
        pr["group_leader"] = leader(p, True)
        if exit_code is not None:
            pr["exit_code"] = exit_code
            pr["end"] = iso(t)
        d = {"@timestamp": iso(t), "event": {"kind": "event", "category": ["process"], "type": [type_],
             "action": action, "id": f"{p['entity_id']}-{action}"},
             "host": HOST, "user": {"id": p["user"]["id"], "name": p["user"]["name"]},
             "process": pr, "data_stream": {"type": "logs", "dataset": "shirudo_spike.process", "namespace": "default"},
             "tags": ["shirudo-spike"]}
        docs.append(d)

    # sshd is the entry leader: it points at itself
    ev(sshd, "exec", T(0), sshd, same_entry=True)
    ev(sess, "fork", T(5), sshd, same_sess=True)
    ev(sess, "exec", T(5.1), sshd, same_sess=True)
    ev(sudo, "fork", T(20), sess)
    ev(sudo, "exec", T(20.1), sess)
    ev(curl, "fork", T(21), sudo)
    ev(curl, "exec", T(21.1), sudo)
    ev(curl, "end", T(22), sudo, type_="end", exit_code=0)
    ev(ls, "fork", T(40), sess)
    ev(ls, "exec", T(40.1), sess)
    ev(ls, "end", T(40.2), sess, type_="end", exit_code=0)
    return docs, entry["entity_id"], entry["start"]


def up():
    st, d = L.es("PUT", f"/_index_template/{TPL}", {
        "index_patterns": ["logs-shirudo_spike.*-*"], "priority": 300, "data_stream": {},
        "composed_of": ["logs@mappings", "logs@settings", "ecs@mappings"],
        "_meta": {"managed_by": "shirudo-spike", "description": "throwaway, delete with spike_session_view.py down"}})
    print("template:", st, d.get("acknowledged", d))
    docs, _, _ = build(dt.datetime.now(dt.timezone.utc))
    n = L.bulk_create(DS, docs)
    L.es("POST", f"/{DS}/_refresh")
    print("indexed:", n)


def check():
    st, r = L.es("POST", f"/{DS}/_search", {"size": 1, "query": {"term": {"process.entry_leader.same_as_process": True}},
                                             "sort": [{"@timestamp": "asc"}], "_source": ["process.entry_leader"]})
    hit = r["hits"]["hits"][0]["_source"]["process"]["entry_leader"]
    print("entry leader:", hit["entity_id"], hit["start"])
    st, m = L.es("GET", f"/{DS}/_mapping/field/process.entry_leader.entity_id,process.start,process.entry_leader.start,process.interactive,event.action")
    for idx, v in m.items():
        for f, spec in v["mappings"].items():
            print("  mapping", f, "->", spec["mapping"][f.split(".")[-1]]["type"])
        break
    q = urllib.parse.urlencode({"index": DS, "sessionEntityId": hit["entity_id"], "sessionStartTime": hit["start"]})
    st, out = L.kb("GET", "/internal/session_view/process_events?" + q, internal=True)
    print("session_view/process_events -> HTTP", st)
    events = out.get("events", []) if isinstance(out, dict) else []
    print("  total:", out.get("total") if isinstance(out, dict) else None, "| events returned:", len(events))
    for e in events[:20]:
        s = e.get("_source", e)
        print("   ", s["event"]["action"], s["process"]["name"], "pid", s["process"]["pid"], "parent", s["process"]["parent"]["name"])
    if st != 200:
        print(str(out)[:500])


def down():
    print(L.es("DELETE", f"/_data_stream/{DS}"))
    print(L.es("DELETE", f"/_index_template/{TPL}"))


if __name__ == "__main__":
    {"up": up, "check": check, "down": down}[sys.argv[1] if len(sys.argv) > 1 else "check"]()
