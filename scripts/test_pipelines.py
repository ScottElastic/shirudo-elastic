#!/usr/bin/env python3
"""Run every Shirudo ingest pipeline against fixtures on the live cluster (_simulate: writes nothing) and assert the ECS output.

  python3 test_pipelines.py            all streams
  python3 test_pipelines.py network    one stream
Needs PyYAML (pip install pyyaml) to read the pipeline files.
"""
import json
import sys
from pathlib import Path

import yaml

import demolib as L
import shirudo_fixtures as F

PKG = Path(__file__).resolve().parent.parent / "package" / "shirudo" / "data_stream"


def get(d, path, default=None):
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


# (stream, doc index) -> {dotted path: expected}; the sentinel PRESENT / ABSENT test existence only
PRESENT, ABSENT = object(), object()
EXPECT = {
    ("health", 0): {"event.severity": 9, "log.level": "info", "host.boot.id": "82639935-1127-4dab-91b5-f818eabc7f13",
                    "shirudo.health.verdict": "ok", "shirudo.health.condition.lsm_attached": "ok",
                    "shirudo.health.condition.xdp_covered": "ok", "shirudo.tamper.load_not_loader": 15, "shirudo.tamper.map_create": 1,
                    "shirudo.tamper.bpf_command": 8, "shirudo.tamper.total": sum(F.BASELINE_TAMPER), "shirudo.integrity.total": 0,
                    "shirudo.integrity.module_signature": 0, "shirudo.upatches.count": 1, "shirudo.quote": F.QUOTE,
                    "shirudo.health.flag.tree_log_mismatch": False, "event.action": "keepalive", "event.category": ["host"],
                    "event.original": PRESENT, "tags": ["preserve_original_event"], "shirudo.record": ABSENT, "error.message": ABSENT, "@timestamp": PRESENT,
                    "host.os.kernel": "7.4.0-rc1-bpf-next+", "observer.product": "shirudo", "observer.version": "58d3fa7"},
    ("health", 1): {"event.severity": 17, "log.level": "error", "shirudo.health.verdict": "tampered",
                    "shirudo.health.condition.keyring_sealed": "alert", "shirudo.health.condition.lsm_attached": "ok",
                    "shirudo.health.flag.tree_log_mismatch": True, "shirudo.tamper.load_not_loader": 19,
                    "shirudo.tamper.total": sum(F.BASELINE_TAMPER) + 4},
    ("exec", 0): {"event.action": "exec", "event.category": ["process"], "event.type": ["start"], "process.name": "curl",
                  "process.executable": "/usr/bin/curl", "process.pid": 4242, "process.user.id": "0", "process.real_user.id": "0",
                  "shirudo.executable.ino": "131077", "shirudo.executable.dev": 259, "shirudo.exec.caller.ino": "131099",
                  "shirudo.exec.interpreter": False, "shirudo.record.count": 1, "@timestamp": PRESENT, "event.start": PRESENT,
                  "shirudo.record.first_seen": PRESENT, "shirudo.cgroup_id": "8123", "error.message": ABSENT,
                  "host.name": "shirudo-vm-1", "shirudo.interval.since": PRESENT, "shirudo.interval.since_unix_nano": ABSENT},
    ("exec", 1): {"process.name": "bash", "process.user.id": "1000", "shirudo.exec.interpreter": True,
                  "process.thread.capabilities.effective": ABSENT},
    ("network", 0): {"event.action": "network_flow", "network.direction": "egress", "network.transport": "tcp", "network.type": "ipv4",
                     "destination.ip": "93.184.216.34", "destination.port": 443, "source.bytes": 2048, "destination.bytes": 8192,
                     "network.bytes": 10240, "network.packets": 32, "process.pid": 4242, "related.ip": ["93.184.216.34"],
                     "shirudo.net.role": "initiator", "event.category": ["network"], "error.message": ABSENT},
    ("network", 1): {"network.direction": "ingress", "source.ip": "198.51.100.7", "source.port": 22, "source.bytes": 8192,
                     "destination.bytes": 2048, "destination.ip": ABSENT},
    ("network", 2): {"event.action": "watchlist_connect", "shirudo.watch.matched": True, "shirudo.watch.category": "cloud-metadata",
                     "destination.ip": "169.254.169.254", "shirudo.watch.attempts": 2},
    ("network", 3): {"event.action": "listen", "destination.port": 4444, "shirudo.net.backlog": 128, "network.transport": "tcp"},
    ("network", 4): {"event.action": "socket_create", "shirudo.socket.family": "packet", "shirudo.socket.type": "raw",
                     "process.pid": 901, "shirudo.socket.owner.pid": 901},
    ("process", 0): {"event.action": "exec", "event.type": ["start"], "process.name": "bash", "process.executable": "/usr/bin/bash",
                     "process.args": ["-bash"], "process.interactive": True, "process.tty.char_device.major": 136,
                     "process.pid": 1201, "process.parent.pid": 900, "process.parent.name": "sshd", "process.start": PRESENT,
                     "process.session_leader.same_as_process": True, "process.session_leader.name": "bash",
                     "process.entry_leader.same_as_process": False, "process.entry_leader.pid": 900,
                     "process.entry_leader.name": "sshd", "process.entry_leader.entry_meta.type": "sshd",
                     "process.group_leader.same_as_process": True, "host.id": "shirudo-vm-1", "user.id": "1000",
                     "process.entity_id": PRESENT, "shirudo.process.session_unknown": False, "error.message": ABSENT},
    ("process", 1): {"process.name": "sudo", "process.user.id": "0", "process.real_user.id": "1000", "process.pid": 1230,
                     "process.parent.pid": 1201, "process.parent.name": "bash", "process.session_leader.same_as_process": False,
                     "process.session_leader.pid": 1201, "process.session_leader.name": "bash", "process.entry_leader.pid": 900},
    ("process", 2): {"process.name": "curl", "process.command_line": "curl http://169.254.169.254/latest/meta-data/",
                     "process.args": ["curl", "http://169.254.169.254/latest/meta-data/"], "process.parent.pid": 1230,
                     "process.parent.name": "sudo", "process.session_leader.pid": 1201},
    ("process", 3): {"event.action": "end", "event.type": ["end"], "process.pid": 1231, "process.exit_code": 0,
                     "process.end": PRESENT, "process.entry_leader.pid": 900, "process.entry_leader.same_as_process": False,
                     "process.executable": ABSENT, "process.args": ABSENT},
    ("process", 4): {"process.name": "sshd", "process.pid": 900, "process.entry_leader.same_as_process": True,
                     "process.entry_leader.entry_meta.type": "sshd", "process.session_leader.pid": 800,
                     "process.session_leader.same_as_process": False, "process.interactive": False, "process.parent.pid": 800},
    ("process", 5): {"process.name": "systemd-executor", "process.executable": "/usr/lib/systemd/systemd-executor",
                     "process.args": ["/usr/lib/systemd/systemd-executor", "--deserialize", "32", "--log-level", "info"],
                     "process.pid": 4574},
    ("block", 0): {"event.action": "exec_denied", "event.outcome": "failure", "event.type": ["denied"], "event.category": ["process"],
                   "file.path": "/usr/bin/id", "file.name": "id", "shirudo.deny.operation": "exec", "shirudo.deny.target": "/usr/bin/id",
                   "shirudo.deny.sandbox_bits": 4, "shirudo.deny.sandbox_names": ["policy-4"], "process.name": "runner", "process.pid": 13318,
                   "process.parent.pid": 13300, "shirudo.record.count": 1, "event.provider": "app-sandbox-audit", "error.message": ABSENT},
    ("block", 1): {"event.action": "connect_denied", "destination.ip": "8.8.8.8", "destination.port": 53, "network.direction": "egress",
                   "network.type": "ipv4", "event.category": ["network"], "shirudo.deny.target": "8.8.8.8:53", "related.ip": ["8.8.8.8"]},
    ("block", 2): {"event.action": "create_denied", "file.name": "web.php", "shirudo.deny.parent": "html", "shirudo.deny.target": "html/web.php",
                   "event.category": ["file"], "shirudo.record.count": 3},
    ("block", 3): {"event.action": "socket_denied", "shirudo.deny.family": 17, "shirudo.deny.socket_type": 3,
                   "shirudo.deny.sandbox_names": ["apache", "php-fpm"], "shirudo.deny.sandbox_bits": 3},
    ("dns", 0): {"event.action": "dns_answer", "dns.type": "answer", "dns.question.name": "evil.example.net",
                 "dns.resolved_ip": ["203.0.113.50"], "dns.question.registered_domain": "example.net", "network.type": "ipv4",
                 "shirudo.dns.answer_count": 3, "related.ip": ["203.0.113.50"], "error.message": ABSENT},
    ("privilege", 0): {"event.action": "setuid_root", "event.category": ["process", "iam"], "process.name": "su", "process.pid": 1500,
                       "process.user.id": "0", "process.real_user.id": "1000", "shirudo.privilege.kind": "setuid_root"},
    ("privilege", 1): {"event.action": "mprotect_exec", "process.name": "python3", "shirudo.privilege.subtype": 5,
                       "shirudo.privilege.aux": "4096", "shirudo.privilege.detail": "anonymous"},
    ("upatch", 0): {"event.kind": "state", "event.action": "upatch_inventory", "event.category": ["configuration"], "shirudo.upatch.name": "app-sandbox-audit",
                    "shirudo.upatch.type": "load", "shirudo.upatch.payload_type": "bpf", "shirudo.upatch.loaded": True, "shirudo.upatch.archived": True,
                    "file.hash.sha256": F.INVENTORY[0]["payload_sha256"], "shirudo.inventory.schema": 1, "@timestamp": PRESENT,
                    "host.name": "shirudo-vm-1", "shirudo.record": ABSENT, "error.message": ABSENT, "observer.product": "shirudo"},
    ("upatch", 1): {"shirudo.upatch.name": "kernel-obs-lineage", "shirudo.upatch.loaded": True},
    ("upatch", 2): {"shirudo.upatch.name": "web-java-agent", "shirudo.upatch.type": "java", "shirudo.upatch.loaded": False},
    ("file", 0): {"event.action": "open", "event.category": ["file"], "event.type": ["access"], "file.path": "/etc/shadow",
                  "file.name": "shadow", "file.directory": "/etc", "process.pid": 4242, "shirudo.file.mode": "r"},
    ("file", 1): {"event.type": ["change", "access"], "file.directory": "/home/scott/.ssh", "file.name": "authorized_keys",
                  "shirudo.file.mode": "w"},
}


def run(stream, docs):
    pipe = yaml.safe_load((PKG / stream / "elasticsearch/ingest_pipeline/default.yml").read_text())
    st, d = L.es("POST", "/_ingest/pipeline/_simulate", {"pipeline": pipe, "docs": [{"_source": x} for x in docs]})
    if st != 200:
        raise SystemExit(f"{stream}: simulate HTTP {st}: {json.dumps(d)[:600]}")
    return d["docs"]


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    sets = F.contract_set()
    bad = total = 0
    for stream, docs in sets.items():
        if only and stream != only:
            continue
        out = run(stream, docs)
        for i, o in enumerate(out):
            if "error" in o:
                print(f"FAIL {stream}[{i}] pipeline error: {json.dumps(o['error'])[:500]}")
                bad += 1
                continue
            src = o["doc"]["_source"]
            for path, want in EXPECT.get((stream, i), {}).items():
                total += 1
                got = get(src, path, ABSENT)
                ok = (got is not ABSENT) if want is PRESENT else (got is ABSENT) if want is ABSENT else got == want
                if not ok:
                    bad += 1
                    print(f"FAIL {stream}[{i}] {path}: want {'present' if want is PRESENT else 'absent' if want is ABSENT else want!r}, got "
                          f"{'absent' if got is ABSENT else got!r}")
            if src.get("event", {}).get("kind") == "pipeline_error":
                bad += 1
                print(f"FAIL {stream}[{i}] pipeline_error: {src.get('error')}")
    if "process" in sets and (not only or only == "process"):
        d = [run("process", sets["process"])[i]["doc"]["_source"] for i in range(5)]
        links = [("bash is sudo's session leader", get(d[0], "process.entity_id"), get(d[1], "process.session_leader.entity_id")),
                 ("bash is sudo's parent", get(d[0], "process.entity_id"), get(d[1], "process.parent.entity_id")),
                 ("sudo is curl's parent", get(d[1], "process.entity_id"), get(d[2], "process.parent.entity_id")),
                 ("every event shares one entry leader", get(d[0], "process.entry_leader.entity_id"), get(d[3], "process.entry_leader.entity_id")),
                 ("curl's exit has curl's entity id", get(d[2], "process.entity_id"), get(d[3], "process.entity_id"))]
        for what, a, b in links:
            total += 1
            if not a or a != b:
                bad += 1
                print(f"FAIL lineage: {what}: {a!r} != {b!r}")
    print(f"{total - bad if bad <= total else 0}/{total} assertions pass" if not bad else f"{bad} failure(s) of {total} assertions")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
