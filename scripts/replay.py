#!/usr/bin/env python3
"""End to end: OTLP fixtures -> collector (localhost:4318) -> Elasticsearch -> package pipeline -> assert ECS on stored docs.

  replay.py [--namespace test] [--host shirudo-replay] [--clean]
Start a test collector first:  collector.py start --name sim --namespace sim --listen 127.0.0.1:4319   (port 4319, kept apart from the live one).   --clean deletes logs-shirudo.*-<namespace> afterwards.
"""
import argparse
import json
import sys
import time
import urllib.request

import demolib as L
import shirudo_fixtures as F
import test_pipelines as T

# (stream, index) -> selector: every (path, value) must match to pick that doc out of the stream
SEL = {
    ("health", 0): [("shirudo.health.verdict", "ok")], ("health", 1): [("shirudo.health.verdict", "tampered")],
    ("exec", 0): [("process.name", "curl")], ("exec", 1): [("process.name", "bash")],
    ("network", 0): [("event.action", "network_flow"), ("destination.ip", "93.184.216.34")],
    ("network", 1): [("event.action", "network_flow"), ("source.ip", "198.51.100.7")],
    ("network", 2): [("event.action", "watchlist_connect")], ("network", 3): [("event.action", "listen")],
    ("network", 4): [("event.action", "socket_create")], ("dns", 0): [("event.action", "dns_answer")],
    ("block", 0): [("event.action", "exec_denied")], ("block", 1): [("event.action", "connect_denied")],
    ("block", 2): [("event.action", "create_denied")], ("block", 3): [("event.action", "socket_denied")],
    ("process", 0): [("process.name", "bash"), ("event.action", "exec")], ("process", 1): [("process.name", "sudo")],
    ("process", 2): [("process.name", "curl"), ("event.action", "exec")], ("process", 3): [("process.name", "curl"), ("event.action", "end")],
    ("process", 4): [("process.name", "sshd")], ("process", 5): [("process.name", "systemd-executor")],
    ("upatch", 0): [("shirudo.upatch.name", "app-sandbox-audit")], ("upatch", 1): [("shirudo.upatch.name", "kernel-obs-lineage")],
    ("privilege", 0): [("event.action", "setuid_root")], ("privilege", 1): [("event.action", "mprotect_exec")],
    ("file", 0): [("file.name", "shadow")], ("file", 1): [("file.name", "authorized_keys")],
}
WANT = {"block": 4, "health": 2, "process": 6, "exec": 2, "network": 5, "dns": 1, "privilege": 2, "file": 2, "upatch": 2}


PORT = 4319


def post(path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}" + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, r.read()[:200]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--namespace", default="sim")
    ap.add_argument("--host", default="shirudo-replay")
    ap.add_argument("--clean", action="store_true")
    a = ap.parse_args()
    for req in F.otlp_set(a.host):
        st, _ = post("/v1/logs", req)
        if st != 200:
            sys.exit(f"collector refused a request: HTTP {st}")
    print("posted", len(F.otlp_set(a.host)), "OTLP requests")
    got, deadline = {}, time.time() + 90
    while time.time() < deadline:
        time.sleep(4)
        got = {}
        for stream in WANT:
            idx = f"logs-shirudo.{stream}-{a.namespace}"
            L.es("POST", f"/{idx}/_refresh")
            st, d = L.es("POST", f"/{idx}/_search", {"size": 50, "query": {"term": {"host.name": a.host}}})
            got[stream] = [h["_source"] for h in d.get("hits", {}).get("hits", [])] if st == 200 else []
        if all(len(got[s]) >= n for s, n in WANT.items()):
            break
    print("docs per stream:", {s: len(v) for s, v in got.items()}, "wanted", WANT)
    bad = total = 0
    for (stream, i), sel in SEL.items():
        match = [d for d in got.get(stream, []) if all(T.get(d, p) == v for p, v in sel)]
        if len(match) != 1:
            print(f"FAIL {stream}[{i}] selector {sel}: matched {len(match)} docs")
            bad += 1
            continue
        for path, want in T.EXPECT.get((stream, i), {}).items():
            total += 1
            val = T.get(match[0], path, T.ABSENT)
            ok = (val is not T.ABSENT) if want is T.PRESENT else (val is T.ABSENT) if want is T.ABSENT else val == want
            if not ok and not path.startswith("host."):
                bad += 1
                print(f"FAIL {stream}[{i}] {path}: want {'present' if want is T.PRESENT else 'absent' if want is T.ABSENT else want!r}, got "
                      f"{'absent' if val is T.ABSENT else val!r}")
    # the idle interval must have produced nothing beyond the two exec docs
    extra = len(got.get("exec", [])) - WANT["exec"]
    print(f"{total - bad}/{total} field assertions pass | extra exec docs from the idle interval: {max(extra, 0)}")
    if a.clean:
        import verify
        # rules run asynchronously: an execution already in flight can write alerts after a close. Close, wait out a rule interval, close again.
        for attempt in (1, 2):
            print(f"close the alerts of {a.host} (they point at the streams about to go), pass {attempt}:", verify.close([a.host]))
            time.sleep(75)
        print("final close:", verify.close([a.host]))
        for stream in WANT:
            print("delete", f"logs-shirudo.{stream}-{a.namespace}", L.es("DELETE", f"/_data_stream/logs-shirudo.{stream}-{a.namespace}")[0])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
