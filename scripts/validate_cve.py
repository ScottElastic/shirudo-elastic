#!/usr/bin/env python3
"""Run a CVE's vendor reproducer on a canary host and record what happened: logs-shirudo.validation-<namespace>.

  validate_cve.py [--host shi3] [--cve CVE-2026-31431] [--namespace default] [--dry-run]

What it does, in order:
  1. refuses any host that is not on the canary allowlist (data/canary.json);
  2. on the host: reads the sysctl the reproducer changes, lists the loaded upatches, runs the reproducer, puts the sysctl back;
  3. works out which of the catalogue's blockers for the CVE were loaded DURING the run (from the host's own list, not from memory);
  4. writes one document: result, what was expected given those shields, and the loaded set's digest.

Results: BROKEN = the exploit worked; SAFE = the kernel is fixed or neutralised; BLOCKED = Shirudo refused it; UNSUPPORTED; ERROR.
A BLOCKED on a kernel that was never vulnerable still shows the shield refuses the exploit's first step; it does not make the kernel vulnerable.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import advisories as ADV
import exposure as X

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPRO_DIR = "/workspace/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer"
# tool name -> (command on the host, sysctl it changes, results it may print)
TOOLS = {
    "cve-2026-31431-repro": {"cmd": f"python3 {REPRO_DIR}/cve-2026-31431-repro.py", "sysctl": "/proc/sys/crypto/af_alg_restrict",
                             "results": {"BROKEN", "SAFE", "BLOCKED", "UNSUPPORTED"}},
}
CVE_TOOL = {"CVE-2026-31431": "cve-2026-31431-repro"}


def canary_ok(name):
    pats = json.loads((HERE / "data" / "canary.json").read_text())["host_patterns"]
    return any(re.fullmatch(p, name) for p in pats)   # fullmatch: the name ends up in a shell command line


def on_target(host, snippet):
    r = subprocess.run([str(HERE / "target.sh"), snippet], capture_output=True, text=True, env={**__import__("os").environ, "SHI_VM": host})
    return r.stdout + r.stderr


def run_remote(host, tool):
    t = TOOLS[tool]
    snippet = f"""
echo "@@HOST=$(hostname)"
echo "@@KERNEL=$(uname -r)"
echo "@@INVENTORY=$(shirudo-runtime upatch list --json 2>/dev/null | tr -d '\\n')"
S={t['sysctl']}
BEFORE=$(cat $S 2>/dev/null || echo none)
echo "@@SYSCTL_BEFORE=$BEFORE"
START=$(date +%s%N)
OUT=$(timeout 90 {t['cmd']} 2>&1); RC=$?
END=$(date +%s%N)
if [ "$BEFORE" != "none" ]; then echo "$BEFORE" > $S 2>/dev/null; fi
echo "@@SYSCTL_AFTER=$(cat $S 2>/dev/null || echo none)"
echo "@@RC=$RC"
echo "@@MS=$(( (END-START)/1000000 ))"
echo "@@OUTPUT=$(printf '%s' "$OUT" | tail -c 600 | tr '\\n' ' ')"
"""
    raw = on_target(host, snippet)
    kv = {}
    for ln in raw.splitlines():
        m = re.match(r"@@([A-Z_]+)=(.*)$", ln)
        if m:
            kv[m.group(1)] = m.group(2)
    return kv, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="shi3", help="the VM name (also the Shirudo host.name)")
    ap.add_argument("--cve", default="CVE-2026-31431")
    ap.add_argument("--namespace", default="default")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if not canary_ok(a.host):
        sys.exit(f"refused: {a.host!r} is not on the canary allowlist (data/canary.json). Reproducers never run on other hosts.")
    tool = CVE_TOOL.get(a.cve) or sys.exit(f"no reproducer is registered for {a.cve}")
    shields = [s for s in json.loads((HERE / "data" / "shields.json").read_text()) if a.cve in s["cves"]]
    kv, raw = run_remote(a.host, tool)
    if "RC" not in kv or "INVENTORY" not in kv:
        sys.exit("the host did not answer as expected:\n" + raw[-800:])
    if kv.get("HOST") != a.host:
        sys.exit(f"refused (after the fact, nothing written): the target reports hostname {kv.get('HOST')!r}, not {a.host!r}")
    inv = json.loads(kv["INVENTORY"])
    loaded = [u for u in inv["upatches"] if u.get("loaded")]
    names = sorted(u["name"] for u in loaded)
    blockers = sorted(s["upatch"] for s in shields if s["class"] == "blocker" and s["upatch"] in names)
    printed = (kv.get("OUTPUT", "").split() or ["ERROR"])[-1]
    result = printed if printed in TOOLS[tool]["results"] and kv["RC"] == "0" else "ERROR"
    shield_state = "loaded" if blockers else "none"
    if blockers:
        expected = next(s["validation"]["expect_with_shield"] for s in shields if s["upatch"] == blockers[0] and s.get("validation"))
    else:
        app, _ = X.applicability(kv["KERNEL"], ADV.load()["cves"][a.cve])
        expected = "BROKEN" if app == "affected" else "SAFE"
    restored = kv.get("SYSCTL_BEFORE") == kv.get("SYSCTL_AFTER")
    now = datetime.now(timezone.utc)
    doc = {"@timestamp": now.isoformat(timespec="seconds"),
           "event": {"kind": "event", "category": ["vulnerability"], "type": ["info"], "action": "cve_validation", "provider": "shirudo-validate",
                     "dataset": "shirudo.validation", "outcome": "success" if result == expected else ("unknown" if result in ("ERROR", "UNSUPPORTED") else "failure")},
           "host": {"name": a.host, "os": {"kernel": kv["KERNEL"]}},
           "vulnerability": {"id": a.cve, "reference": f"https://nvd.nist.gov/vuln/detail/{a.cve}"},
           "shirudo": {"validation": {"run_id": now.strftime("%Y%m%dT%H%M%SZ"), "tool": tool, "result": result, "expected": expected,
                                      "met_expectation": result == expected, "shield_state": shield_state, "shields_loaded": names,
                                      "set_sha256": X.set_digest(loaded), "canary": True, "duration_ms": int(kv.get("MS", 0)), "restored": restored,
                                      "output": kv.get("OUTPUT", "")[-300:]}}}
    print(f"{a.host} {a.cve} {tool}: {result} (expected {expected}) | kernel {kv['KERNEL']} | shield {shield_state}"
          f"{' [' + ', '.join(blockers) + ']' if blockers else ''} | sysctl {'restored' if restored else 'NOT RESTORED: ' + kv.get('SYSCTL_BEFORE', '?') + ' -> ' + kv.get('SYSCTL_AFTER', '?')}")
    if a.dry_run:
        print(json.dumps(doc, indent=1))
        return
    import demolib as L
    stream = f"logs-shirudo.validation-{a.namespace}"
    L.bulk_create(stream, [{**doc, **L.stream_fields(stream)}])
    print("wrote 1 validation document to", stream)


if __name__ == "__main__":
    main()
