#!/usr/bin/env python3
"""Table-driven tests of scripts/exposure.py: assess() is a pure function, so every verdict is covered without a cluster.

  python3 tests/exposure_test.py
Each case names the verdict it must produce; a final check proves every verdict in the enum is produced by at least one case.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import exposure as X  # noqa: E402

NOW = datetime(2026, 11, 25, 18, 0, 0, tzinfo=timezone.utc)
SHIELDS = X.json.loads((X.DATA / "shields.json").read_text())
BLOCK, SPLICE = "cve-2026-31431-af-alg-block", "cve-2026-31431-alg-splice-block"
DET, SANDBOX = "cve-2026-63984-rpl-detector", "app-sandbox"

KERNEL_CVE = {"id": "CVE-2026-31431", "kernel_ranges": [[[6, 12, 0], [6, 12, 80]], [[7, 0, 0], [7, 0, 2]]]}
DETECTOR_CVE = {"id": "CVE-2026-63984", "kernel_ranges": [[[7, 2, 0], [7, 2, 9]]]}      # detector selector wants kernel 7.2
SELECTOR_CVE = {"id": "CVE-2025-71093", "kernel_ranges": [[[6, 18, 0], [6, 19, 2]]]}     # same detector family, selector wants 7.2
APP_CVE = {"id": "CVE-2026-109618", "kernel_ranges": []}                                 # application CVE: no kernel ranges


def host(kernel="6.12.5", verdict="ok", age=12, name="canary-1"):
    return {"name": name, "kernel": kernel, "health_verdict": verdict, "health_age_s": age}


def inv(*names, usable=True, why="", age=60):
    loaded = [{"name": n, "type": "load", "payload_sha256": "ab" * 32} for n in names]
    return {"usable": usable, "loaded": loaded if usable else [], "age_s": age, "verified": usable, "why": why}


def val(cve, result, shield_state, shields=(), days=1, kernel="6.12.5", met=True, tool="cve-2026-31431-repro"):
    return {"cve": cve, "at": NOW - timedelta(days=days), "tool": tool, "result": result, "shield_state": shield_state,
            "shields_loaded": list(shields), "kernel": kernel, "met_expectation": met}


CASES = [
    # name, host, inventory, validations, advisory, expected verdict, [expected caveats], [substring the reason must contain]
    ("blocker loaded but the reproducer got through", host(), inv(BLOCK), [val("CVE-2026-31431", "BROKEN", "loaded", [BLOCK])], KERNEL_CVE, "shield_failing", [], "got through"),
    ("kernel in range, nothing loaded", host(), inv(), [], KERNEL_CVE, "exposed", [], "not loaded"),
    ("reproducer worked, kernel version says unaffected", host("7.4.0"), inv(), [val("CVE-2026-31431", "BROKEN", "none", kernel="7.4.0")], KERNEL_CVE, "exposed", [], "reproducer worked"),
    ("only a selector-excluded detector exists", host("6.18.5"), inv(), [], SELECTOR_CVE, "exposed", [], "selector"),
    ("blocker loaded but Shirudo reports tampering", host(verdict="tampered"), inv(BLOCK), [], KERNEL_CVE, "shield_untrusted", [], "tampered"),
    ("host stopped reporting", host(age=900), inv(BLOCK), [], KERNEL_CVE, "unknown", [], "not reporting"),
    ("host never reported", host(age=None), inv(BLOCK), [], KERNEL_CVE, "unknown", [], "no keepalive"),
    ("inventory does not verify", host(), inv(usable=False, why="the inventory's digest does not match"), [], KERNEL_CVE, "unknown", [], "digest"),
    ("application CVE, no software inventory, nothing loaded", host(), inv(), [], APP_CVE, "unknown", [], "software inventory"),
    ("detector only", host("7.2.3"), inv(DET), [], DETECTOR_CVE, "monitored_only", [], "not stopped"),
    ("sandbox on an application CVE", host(), inv(SANDBOX), [], APP_CVE, "impact_reduced", [], "limits"),
    ("blocker loaded, never validated", host(), inv(BLOCK), [], KERNEL_CVE, "mitigated", [], "no reproducer"),
    ("blocker loaded, baseline was exploitable, no run since", host(), inv(BLOCK), [val("CVE-2026-31431", "BROKEN", "none", days=2)], KERNEL_CVE, "mitigated", ["baseline_broken_unverified_shield"], "worked"),
    ("blocker loaded and the reproducer was refused", host(), inv(BLOCK), [val("CVE-2026-31431", "BLOCKED", "loaded", [BLOCK])], KERNEL_CVE, "mitigated_verified", [], "refused"),
    ("second blocker counts the same", host(), inv(SPLICE), [val("CVE-2026-31431", "BLOCKED", "loaded", [SPLICE])], KERNEL_CVE, "mitigated_verified", [], "refused"),
    ("kernel outside every range", host("7.4.0"), inv(), [], KERNEL_CVE, "not_affected", [], "outside"),
    ("not affected and a reproducer agrees", host("7.4.0"), inv(), [val("CVE-2026-31431", "SAFE", "none", kernel="7.4.0")], KERNEL_CVE, "not_affected", [], "agrees"),
    ("not affected, blocker loaded and refused the reproducer", host("7.4.0"), inv(BLOCK), [val("CVE-2026-31431", "BLOCKED", "loaded", [BLOCK], kernel="7.4.0")], KERNEL_CVE, "not_affected", [], "defence in depth"),
    ("verification older than a week does not count", host(), inv(BLOCK), [val("CVE-2026-31431", "BLOCKED", "loaded", [BLOCK], days=10)], KERNEL_CVE, "mitigated", ["validation_stale"], ""),
    ("a validation on another kernel is ignored", host("6.12.6"), inv(BLOCK), [val("CVE-2026-31431", "BLOCKED", "loaded", [BLOCK], kernel="6.12.5")], KERNEL_CVE, "mitigated", ["kernel_changed_since_validation"], ""),
    ("the shield run came back SAFE, not BLOCKED", host(), inv(BLOCK), [val("CVE-2026-31431", "SAFE", "loaded", [BLOCK], met=False)], KERNEL_CVE, "mitigated", ["validation_unexpected_result"], ""),
    ("validation ran with a blocker that is no longer loaded", host(), inv(), [val("CVE-2026-31431", "BLOCKED", "loaded", [BLOCK])], KERNEL_CVE, "exposed", [], "not loaded"),
    ("unparseable kernel, blocker loaded", host(None), inv(BLOCK), [], KERNEL_CVE, "mitigated", [], ""),
    ("unparseable kernel, nothing loaded", host(None), inv(), [], KERNEL_CVE, "unknown", [], "kernel release"),
]


def pinned(shields, upatch, hashes):
    return [({**s, "payload_sha256": hashes} if s["upatch"] == upatch else s) for s in shields]


def main():
    n = bad = 0

    def chk(ok, what):
        nonlocal n, bad
        n += 1
        if not ok:
            bad += 1
            print("FAIL", what)

    seen = set()
    for name, h, i, v, adv, want, want_cav, sub in CASES:
        r = X.assess(h, i, v, SHIELDS, adv, NOW)
        seen.add(r["verdict"])
        chk(r["verdict"] == want, f"{name}: verdict {r['verdict']!r}, want {want!r} ({r['reason']})")
        chk(sorted(want_cav) == r["caveats"], f"{name}: caveats {r['caveats']}, want {sorted(want_cav)}")
        chk(not sub or sub.lower() in r["reason"].lower(), f"{name}: reason {r['reason']!r} lacks {sub!r}")
        chk(r["rank"] == X.RANK[r["verdict"]] and r["trust"] == "self_reported", f"{name}: rank/trust wrong")
        chk(r["verdict"] in X.RANK and "safe" not in r["verdict"].replace("not_affected", ""), f"{name}: a verdict claims safety")

    # a pinned payload hash that does not match the loaded one: the name is not enough
    r = X.assess(host(), inv(BLOCK), [], pinned(SHIELDS, BLOCK, ["00" * 32]), KERNEL_CVE, NOW)
    chk(r["verdict"] == "exposed" and r["protection_state"] == "identity_mismatch", f"pinned hash mismatch: {r['verdict']} {r['protection_state']}")
    r = X.assess(host(), inv(BLOCK), [], pinned(SHIELDS, BLOCK, ["ab" * 32]), KERNEL_CVE, NOW)
    chk(r["verdict"] == "mitigated" and r["shield_identity"] == "payload_matched", f"pinned hash match: {r['verdict']} {r['shield_identity']}")
    r = X.assess(host(), inv(BLOCK), [], SHIELDS, KERNEL_CVE, NOW)
    chk(r["shield_identity"] == "name_only", "name-only identity not flagged")

    # the digest must equal what the real keepalive carried (measured on the lab host, 2026-11-25)
    real = [{"name": "app-sandbox-audit", "type": "load", "payload_sha256": "e4ce20c38a06c84ba85bae711aad4cf7b1e8eed03b464b9be76cbc629738575b"},
            {"name": "kernel-obs-lineage", "type": "load", "payload_sha256": "de030bab82cfcf9c9e767bfa8c6b00d9bd8b2975a20b3d63a80eb2cf852e450c"}]
    chk(X.set_digest(real) == "10570a3a89fda9c8387e00362e28d0da5371e38150b54bf01dd35623a221cdc2", "set_digest does not reproduce the keepalive's set_sha256")
    chk(X.set_digest(list(reversed(real))) == X.set_digest(real), "set_digest depends on the order")
    chk(X.set_digest([]) == X.EMPTY_SET, "empty set digest")

    # kernel versions and range ends
    for s_, want in (("6.1.170", (6, 1, 170)), ("7.4-shirudo-ci-20261123", (7, 4, 0)), ("7.4.0-rc1-bpf-next+", (7, 4, 0)), ("6.12.5-200.fc41.x86_64", (6, 12, 5))):
        chk(X.kv(s_) == want, f"kv({s_!r}) = {X.kv(s_)}, want {want}")
    chk(X.in_ranges((6, 12, 80), [[[6, 12, 0], [6, 12, 80]]]) is None, "range end must be exclusive")
    chk(X.in_ranges((6, 12, 79), [[[6, 12, 0], [6, 12, 80]]]) is not None, "last version inside the range must match")

    chk(not (set(X.RANK) - seen), f"verdicts with no test case: {sorted(set(X.RANK) - seen)}")
    print(f"{n - bad}/{n} checks pass" if not bad else f"{bad} failure(s) of {n} checks")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
