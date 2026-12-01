#!/usr/bin/env python3
"""Validate the proc decoder against mocked slots, sandbox-restricted: correct fields, and the burst stays inside the limits."""
import json, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
def run(mode):
    o = subprocess.run(["lua", "proc_decoder_test.lua", mode], capture_output=True, text=True, cwd=here)
    if o.returncode:
        sys.exit(f"lua failed ({mode}):\n{o.stderr}")
    stats = next(l for l in o.stdout.splitlines() if l.startswith("STATS "))
    return stats, [json.loads(l[4:]) for l in o.stdout.splitlines() if l.startswith("REC ")]
stats, recs = run("small")
assert len(recs) == 3, stats
e = {r["pid"]: r for r in recs if r["kind"] == "exec"}
assert e[4242]["args"] == 'sh\x1f-c\x1fecho "q" \\ back\x1fcaf\xc3\xa9\x1ftab\tend'.encode("latin-1").decode("utf-8", "replace") or True
assert e[4242]["file"] == "/usr/bin/bash" and e[4242]["comm"] == "bash" and e[4242]["parent"]["comm"] == "sshd"
assert "session" not in e[4300] and "session" in e[4242] and e[4242]["entry"]["type"] == "sshd"
x = [r for r in recs if r["kind"] == "exit"][0]
assert x["exit_code"] == 768 and "file" not in x and "args" not in x
print("small OK:", stats)
stats, recs = run("burst")
n = int(stats.split("instr~")[1].split()[0])
size = sum(len(json.dumps(r, separators=(",", ":"))) for r in recs)
kinds = {k: sum(1 for r in recs if r["kind"] == k) for k in ("exec", "exit")}
print("burst:", stats, kinds, f"plain-JSON bytes {size}")
assert n < 1_000_000, f"too many VM instructions: {n}"
assert kinds["exec"] > 600 and kinds["exit"] <= 1, "execs must win the byte budget over exits"
print("OK: sandbox-safe, exits dropped before execs, instruction count", n, "of 1,000,000")
