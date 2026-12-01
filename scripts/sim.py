#!/usr/bin/env python3
"""Drive the full Shirudo path with synthetic hosts: OTLP -> collector -> Elasticsearch -> package pipeline -> rules.

  sim.py baseline            backdated healthy keepalives for shirudo-sim-1 (so counter *rises* have a baseline)
  sim.py heartbeat           one healthy keepalive now
  sim.py fire block          guard counters rise (unsigned BPF load, protected map write, keyring write)
  sim.py fire bpfload        refused BPF program loads (what a crash-looping BPF agent causes)
  sim.py fire kernel         integrity counters rise (/dev/mem, unsigned module)
  sim.py fire verdict        verdict tampered
  sim.py fire imds|cred|ptrace|write|rawsock|kmod|overflow
  sim.py status              alerts by rule in the project space
  sim.py cleanup [--yes]     delete the sim data streams (alerts stay until you ask)
Needs the collector on localhost:4318 started with --namespace sim.
"""
import json
import os
import sys
import time
import urllib.request

import demolib as L
import shirudo_fixtures as F

HOST, NS = os.environ.get("SIM_HOST", "shirudo-sim-1"), "sim"
STREAMS = ("health", "exec", "network", "dns", "privilege", "file")


def post(req):
    r = urllib.request.Request("http://127.0.0.1:" + os.environ.get("SIM_PORT", "4318") + "/v1/logs", data=json.dumps(req).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as x:
        return x.status


def keepalive(age_s=0, **kw):
    t = time.time() - age_s
    body = F.keepalive_body(boot_id="sim-boot-0001-aaaa-bbbbbbbbbbbb", **kw)
    return post(F.otlp_keepalive(HOST, body, t, verdict=kw.get("verdict", "ok")))


def snap(mapname, rec, up="kernel-obs"):
    t = time.time()
    return post(F.otlp_snapshot(HOST, up, mapname, F.snapshot_body(up, mapname, rec if isinstance(rec, list) else [rec], t), t))


def bump(base, **inc):
    names = ("LoadNotLoader LoadUnsigned LoadUnverified LoadKeyringKind LoadKeyring MapCreate MapWrite MapFdWrite ProgRun ProgAttach "
             "ObjPin BpfCommand ExeIdentity KeyringWrite PinUnlink PinRename PinXattr BpffsUmount BpffsUmountAbove BpffsMount SealWrite").split()
    out = list(base)
    for k, v in inc.items():
        out[names.index(k)] += v
    return out


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "baseline":
        for age in (25 * 60, 18 * 60, 11 * 60, 6.5 * 60):
            keepalive(age)
        print("baseline: 4 keepalives back-dated 25/18/11/6.5 min")
    elif cmd == "heartbeat":
        print("heartbeat", keepalive())
    elif cmd == "fire":
        what = sys.argv[2]
        if what == "block":
            keepalive(0, tamper=bump(F.BASELINE_TAMPER, LoadUnsigned=1, MapWrite=2, KeyringWrite=1, ProgAttach=3))
        elif what == "bpfload":
            keepalive(0, tamper=bump(F.BASELINE_TAMPER, LoadNotLoader=118, BpfCommand=50))
        elif what == "kernel":
            ing = [0] * 22
            ing[1] = 2   # DevMem
            ing[0] = 1   # ModuleSignature
            keepalive(0, integrity=ing)
        elif what == "verdict":
            keepalive(0, verdict="tampered", cond=5461 | (3 << 2))
        elif what == "imds":
            snap("watch", F.watch_record(pid=7001))
        elif what == "cred":
            snap("priv", F.priv_record("cred_anomaly", "exploit", 7002, 1000, 0))
        elif what == "ptrace":
            snap("priv", F.priv_record("ptrace_attach", "gdb", 7003, 1000, 1000))
        elif what == "write":
            snap("file", F.file_record("/root/.ssh/authorized_keys", "w", 7004))
        elif what == "rawsock":
            snap("socket", F.socket_record(pid=7005))
        elif what == "kmod":
            snap("priv", F.priv_record("module_request", "modprobe", 7006, 0, 0, detail="nf_tables"))
        elif what == "overflow":
            body = F.snapshot_body("kernel-obs", "exec", [F.exec_record()])
            body["interval"]["overflow"] = 17
            t = time.time()
            post(F.otlp_snapshot(HOST, "kernel-obs", "exec", body, t))
        else:
            sys.exit("unknown scenario")
        print("fired", what)
    elif cmd == "status":
        st, d = L.es("POST", f"/.alerts-security.alerts-{L.SPACE}/_search", {"size": 0, "query": {"term": {"kibana.alert.workflow_status": "open"}},
                     "aggs": {"r": {"terms": {"field": "kibana.alert.rule.name", "size": 30}}}})
        if st != 200:
            print("alerts index not readable yet:", st)
            return
        for b in d["aggregations"]["r"]["buckets"]:
            print(f"{b['doc_count']:4d}  {b['key']}")
        print("total open alerts:", d["hits"]["total"]["value"])
    elif cmd == "cleanup":
        for s in STREAMS:
            print("delete", s, L.es("DELETE", f"/_data_stream/logs-shirudo.{s}-{NS}")[0])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
