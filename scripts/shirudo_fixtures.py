#!/usr/bin/env python3
"""Shirudo data as the wire carries it, built from the documented formats (stdlib only).

Sources: Documentation/reference/formats/{keepalive,map-export,otlp}.rst and upatches/kernel-obs/decoders/*.lua.
Real captures from a live target replace these where noted in tests/README; the shapes are the same.

Three views of the same event:
  otlp_*()      the OTLP/HTTP JSON request a target POSTs (feed to the collector)
  contract_*()  the document the reference collector hands Elasticsearch (feed to the ingest pipeline)
  records       the decoder record, shared by both
"""
import json
import time

TAMPER_N, INTEGRITY_N = 43, 22
# A healthy target already shows some baseline refusals at boot (docs example): LoadNotLoader 15, MapCreate 1, ...
BASELINE_TAMPER = [15, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 7, 0, 0, 2,
                   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
HASH = "5f0c2e8b7a1d4c3f9e6b2a0d8c7f1e3b5a9d4c2e6f8b0a1d3c5e7f9b2d4a6c8e"


def ns(t: float | None = None) -> str:
    return str(int((time.time() if t is None else t) * 1e9))


def keepalive_body(boot_id="82639935-1127-4dab-91b5-f818eabc7f13", verdict="ok", cond=5461, flags=0,
                   tamper=None, integrity=None, kernel="7.4.0-rc1-bpf-next+", count=1, not_ok=0, set_sha256=None) -> str:
    """The exact bytes a TPM quotes: one compact JSON object, 23 keys in the documented order."""
    body = {
        "schema": "shirudo.keepalive/1", "boot_id": boot_id, "version_id": "d0d7aa800303439023907d1979d917d46a21bec21f816689c138728a28e84af9",
        "config_root": "6d5ed552f448a1c07e3b9d24f5a86c1e0b7d93f2c4e5a6b7180c9d2e3f4a5b6c", "kernel_release": kernel,
        "image_id": None, "image_version": None, "image_root": None, "verdict": verdict, "cond": cond, "flags": flags,
        "tamper": list(BASELINE_TAMPER if tamper is None else tamper), "integrity": list([0] * INTEGRITY_N if integrity is None else integrity),
        "tree_id": None, "generation": None, "base_seq": None, "last_seq": None, "base_root": None, "projection_root": None,
        "mask": None, "set_sha256": set_sha256 or HASH, "count": count, "not_ok": not_ok}
    return json.dumps(body, separators=(",", ":"))


QUOTE = "attest=ZmFrZQ==;sig=ZmFrZQ==;ak=ZmFrZQ=="


# ---- OTLP JSON helpers ------------------------------------------------------------------------------------------
def any_value(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, list):
        return {"arrayValue": {"values": [any_value(x) for x in v]}}
    if isinstance(v, dict):
        return {"kvlistValue": {"values": [{"key": k, "value": any_value(x)} for k, x in v.items()]}}
    return {"stringValue": "" if v is None else str(v)} if v is not None else {}


def _wrap(host, scope, record, version="58d3fa7"):
    return {"resourceLogs": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "shirudo"}},
        {"key": "service.version", "value": {"stringValue": version}},
        {"key": "host.name", "value": {"stringValue": host}}]},
        "scopeLogs": [{"scope": {"name": scope, "version": version}, "logRecords": [record]}]}]}


def otlp_keepalive(host, body: str, t=None, quote=QUOTE, verdict="ok"):
    sev = {"ok": (9, "INFO"), "degraded": (13, "WARN"), "init-pending": (13, "WARN"), "reboot-pending": (13, "WARN")}.get(verdict, (17, "ERROR"))
    rec = {"timeUnixNano": ns(t), "observedTimeUnixNano": ns(t), "severityNumber": sev[0], "severityText": sev[1],
           "eventName": "shirudo.keepalive", "body": {"stringValue": body},
           "attributes": [{"key": "shirudo.quote", "value": {"stringValue": quote}}]}
    return _wrap(host, "shirudo.keepalive", rec)


def otlp_snapshot(host, upatch, mapname, body: dict, t=None):
    attrs = {"shirudo.upatch.name": upatch, "shirudo.upatch.location": "lsm/bprm_check_security", "shirudo.map.name": mapname,
             "shirudo.map.type": "BPF_MAP_TYPE_ARENA", "shirudo.map.max_entries": 1, "shirudo.map.n_entries": 1,
             "shirudo.map.n_cpus": 0, "shirudo.map.serialized": True, "shirudo.map.truncated": False}
    rec = {"timeUnixNano": ns(t), "observedTimeUnixNano": ns(t), "severityNumber": 9, "severityText": "INFO",
           "eventName": "shirudo.bpf.map.snapshot", "body": any_value(body),
           "attributes": [{"key": k, "value": any_value(v)} for k, v in attrs.items()]}
    return _wrap(host, "shirudo.upatch.maps", rec)


def snapshot_body(upatch, mapname, records, t=None, span=5.0):
    now = time.time() if t is None else t
    return {"schema": 1, "upatch": upatch, "map": mapname,
            "interval": {"since_unix_nano": ns(now - span), "used": len(records), "overflow": 0, "lost": 0, "peek": False},
            "records": records}


# ---- decoder records (shapes copied from upatches/kernel-obs/decoders/*.lua) --------------------------------------
def _seen(t, first=4.0, last=0.5):
    return {"first_seen_unix_nano": ns(t - first), "last_seen_unix_nano": ns(t - last)}


def exec_record(name="curl", path="/usr/bin/curl", pid=4242, uid=0, euid=0, ino="131077", dev=259, cgroup="8123",
                caller_ino="131099", cap="0000003fffffffff", count=1, interpreter=False, t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": dev, "ino": ino}, "cgroup_id": cgroup, "euid": euid, "uid": uid, "pid": pid,
         "interpreter": interpreter, "caller_inferred": False, "path_truncated": False, "exec_count": str(count),
         "cap_effective": str(int(cap, 16)), "name": name, "path": path, "caller": {"dev": dev, "ino": caller_ino}}
    r.update(_seen(t))
    return r


def net_record(address="93.184.216.34", port=443, role="initiator", proto="tcp", family=2, pid=4242, tx=2048, rx=8192, t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131077"}, "cgroup_id": "8123", "family": family, "proto": proto,
         "role": role, "address": address, "port": port, "count": "3", "tx_packets": "12", "tx_bytes": str(tx),
         "rx_packets": "20", "rx_bytes": str(rx), "pid": pid}
    r.update(_seen(t))
    return r


def watch_record(address="169.254.169.254", port=80, pid=4242, t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131077"}, "cgroup_id": "8123", "family": 2, "proto": "tcp",
         "address": address, "port": port, "attempts": "2", "tx_packets": "4", "tx_bytes": "512", "pid": pid}
    r.update(_seen(t))
    return r


def listen_record(address="0.0.0.0", port=4444, pid=777, kind="listen", t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131080"}, "cgroup_id": "8123", "family": 2, "proto": "tcp",
         "kind": kind, "address": address, "port": port, "count": "1", "pid": pid, "backlog": 128}
    r.update(_seen(t))
    return r


def socket_record(operation="create", family_name="packet", type_name="raw", pid=901, t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "owner": {"executable": {"dev": 259, "ino": "131090"}, "cgroup_id": "8123", "pid": pid, "known": True, "inferred": False},
         "actor": {"executable": {"dev": 259, "ino": "131090"}, "cgroup_id": "8123", "pid": pid, "known": True},
         "family": 17, "family_name": family_name, "type": 3, "type_name": type_name, "operation": operation, "protocol": 0,
         "level": 0, "option": 0, "count": "1", "bytes_requested": "0"}
    r.update(_seen(t))
    return r


def dns_record(names=(("evil.example.net", 2), ("cdn.evil.example.net", 1)), address="203.0.113.50", t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131077"}, "cgroup_id": "8123", "family": 2, "address": address,
         "answer_count": "3", "names": [{"name": n, "seen_count": str(c), "last_seen_unix_nano": ns(t - 1 - i)} for i, (n, c) in enumerate(names)]}
    r.update(_seen(t))
    return r


def priv_record(kind="setuid_root", name="su", pid=1500, uid=1000, euid=0, subtype=0, aux="0", detail="", t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131120"}, "cgroup_id": "8123", "kind": kind, "subtype": subtype,
         "euid": euid, "uid": uid, "count": "1", "pid": pid, "aux": aux, "name": name, "detail": detail}
    r.update({"first_seen_unix_nano": ns(t - 3), "last_seen_unix_nano": ns(t - 0.2)})
    return r


def file_record(path="/etc/shadow", mode="r", pid=4242, euid=0, rule=1, t=None, idx=1):
    t = time.time() if t is None else t
    r = {"entry_index": idx, "executable": {"dev": 259, "ino": "131077"}, "cgroup_id": "8123", "euid": euid, "mode": mode, "path": path,
         "count": "2", "pid": pid, "rule": rule, "fs_magic": str(0xEF53)}
    r.update(_seen(t))
    return r



def deny_record(op="exec", sandboxes=4, pid=13318, comm="runner", path="", address="", family=2, port=0, name="", parent="", socket_type=0, count=1, t=None):
    t = time.time() if t is None else t
    r = {"sandboxes": str(sandboxes), "op": op, "pid": pid, "count": str(count), "uid": 0, "ppid": 13300, "comm": comm,
         "executable": {"dev": 259, "ino": "131500"}, "cgroup_id": "8123",
         "first_seen_unix_nano": ns(t - 3), "last_seen_unix_nano": ns(t - 0.4)}
    if path: r["path"] = path
    if address: r["address"], r["family"], r["port"] = address, family, port
    if op == "socket": r["family"], r["socket_type"] = family, socket_type
    if name: r["name"], r["parent"] = name, parent
    return r


# ---- process lineage (kernel-obs-lineage proc table, decoder: decoders/proc.lua) ------------------------------------
def proc_session(t=None):
    """An ssh login: sshd(entry) -> bash(session leader, tty) -> sudo -> curl to the metadata service, then curl exits."""
    t = time.time() if t is None else t
    sshd0, bash0, sudo0, curl0 = t - 300, t - 290, t - 60, t - 59
    sshd = {"pid": 900, "start_unix_nano": ns(sshd0), "comm": "sshd"}
    bash = {"pid": 1201, "start_unix_nano": ns(bash0), "comm": "bash"}
    sudo = {"pid": 1230, "start_unix_nano": ns(sudo0), "comm": "sudo"}
    entry = {"pid": 900, "start_unix_nano": ns(sshd0), "type": "sshd", "comm": "sshd"}
    tty = 136 << 20

    def rec(kind, who, parent, when, comm, file="", args="", uid=1000, euid=1000, session=bash, exit_code=0, idx=1, group=None):
        r = {"entry_index": idx, "kind": kind, "pid": who["pid"], "time_unix_nano": ns(when), "start_unix_nano": who["start_unix_nano"],
             "parent": parent, "session": session, "group": group or {"pid": who["pid"], "start_unix_nano": who["start_unix_nano"]},
             "entry": entry, "tty": tty, "uid": uid, "euid": euid, "gid": uid, "session_unknown": False, "group_unknown": False,
             "args_truncated": False, "walk_cut": False, "exit_code": exit_code << 8, "executable": {"dev": 259, "ino": str(131000 + who["pid"])},
             "cgroup_id": "8123", "comm": comm, "file": file, "args": args}
        return r

    return [
        rec("exec", bash, sshd, bash0, "bash", "/usr/bin/bash", "-bash", idx=1),
        rec("exec", sudo, bash, sudo0, "sudo", "/usr/bin/sudo", "sudo\x1fcurl\x1fhttp://169.254.169.254/latest/meta-data/", uid=1000, euid=0, idx=2),
        rec("exec", {"pid": 1231, "start_unix_nano": ns(curl0)}, sudo, curl0, "curl", "/usr/bin/curl",
            "curl\x1fhttp://169.254.169.254/latest/meta-data/", uid=0, euid=0, idx=3),
        rec("exit", {"pid": 1231, "start_unix_nano": ns(curl0)}, sudo, curl0 + 1.5, "curl", uid=0, euid=0, exit_code=0, idx=4),
        # the entry leader's own exec: the per-connection sshd, child of the shared listener (pid 800), its own entry leader
        dict(rec("exec", sshd, {"pid": 800, "start_unix_nano": ns(t - 4000), "comm": "sshd"}, sshd0, "sshd", "/usr/sbin/sshd",
                 "sshd: scott [priv]", uid=0, euid=0, idx=5, session={"pid": 800, "start_unix_nano": ns(t - 4000), "comm": "sshd"}),
             tty=0, entry=entry),
        # captured from a live target: systemd runs its executor with fexecve, so comm is the fd number
        rec("exec", {"pid": 4574, "start_unix_nano": ns(t - 20)}, {"pid": 4563, "start_unix_nano": ns(t - 100), "comm": "systemd"}, t - 20, "9",
            "/proc/self/fd/9", "/usr/lib/systemd/systemd-executor\x1f--deserialize\x1f32\x1f--log-level\x1finfo", uid=0, euid=0, idx=6,
            session={"pid": 4563, "start_unix_nano": ns(t - 100), "comm": "systemd"}),
    ]


# ---- the collector contract: what the pipeline receives -----------------------------------------------------------
def contract_snapshot(host, upatch, mapname, record, interval, t=None, version="58d3fa7"):
    iv = dict(interval)
    return {"host": {"name": host}, "service": {"version": version},
            "shirudo": {"map": {"name": mapname}, "upatch": {"name": upatch}, "export_time_unix_nano": ns(t),
                        "interval": iv, "record": record}}


def contract_keepalive(host, body: str, t=None, quote=QUOTE, version="58d3fa7"):
    return {"host": {"name": host}, "service": {"name": "shirudo", "version": version}, "event": {"original": body},
            "shirudo": {"quote": quote, "export_time_unix_nano": ns(t), "record": json.loads(body)}}


# ---- upatch inventory (`shirudo-runtime upatch list --json`) ------------------------------------------------------
INVENTORY = [
    {"name": "app-sandbox-audit", "type": "load", "payload_type": "bpf", "loaded": True, "archived": True,
     "payload_sha256": "e4ce20c38a06c84ba85bae711aad4cf7b1e8eed03b464b9be76cbc629738575b"},
    {"name": "kernel-obs-lineage", "type": "load", "payload_type": "bpf", "loaded": True, "archived": True,
     "payload_sha256": "de030bab82cfcf9c9e767bfa8c6b00d9bd8b2975a20b3d63a80eb2cf852e450c"},
]


def set_digest(upatches):
    """What the keepalive's set_sha256 is: SHA256 over the name-sorted listing '[java ]<payload sha256> <name>\n' of the loaded upatches
    (util/chain.c, chain_init_event). An empty set hashes the empty string."""
    import hashlib
    ups = sorted((u for u in upatches if u.get("loaded")), key=lambda u: u["name"].encode())
    listing = "".join(("java " if u.get("type") == "java" else "") + u["payload_sha256"] + " " + u["name"] + "\n" for u in ups)
    return hashlib.sha256(listing.encode()).hexdigest()


def inventory_body(upatches=None) -> str:
    """The exact text `shirudo-runtime upatch list --json` prints."""
    return json.dumps({"schema": 1, "upatches": INVENTORY if upatches is None else upatches}, separators=(",", ":"))


def otlp_inventory(host, body: str, t=None, version="58d3fa7"):
    rec = {"timeUnixNano": ns(t), "observedTimeUnixNano": ns(t), "severityNumber": 9, "severityText": "INFO",
           "eventName": "shirudo.upatch.inventory", "body": {"stringValue": body}}
    return _wrap(host, "shirudo.upatch.inventory", rec, version)


def contract_inventory(host, entry, t=None, version="58d3fa7"):
    return {"host": {"name": host}, "service": {"version": version},
            "shirudo": {"export_time_unix_nano": ns(t), "inventory": {"schema": 1.0}, "record": dict(entry)}}


def contract_set(host="shirudo-vm-1", t=None):
    """One doc of every kind, keyed by data stream, for pipeline tests."""
    t = time.time() if t is None else t
    iv = snapshot_body("kernel-obs", "x", [], t)["interval"]
    mk = lambda up, m, rec: contract_snapshot(host, up, m, rec, iv, t)  # noqa: E731
    return {
        "health": [contract_keepalive(host, keepalive_body(), t),
                   contract_keepalive(host, keepalive_body(verdict="tampered", cond=5461 | (3 << 2), flags=0b100,
                                                           tamper=[BASELINE_TAMPER[0] + 4] + BASELINE_TAMPER[1:]), t)],
        "exec": [mk("kernel-obs", "exec", exec_record(t=t)),
                 mk("kernel-obs", "exec", exec_record("bash", "/usr/bin/bash", 900, 1000, 1000, interpreter=True, cap="0", t=t))],
        "network": [mk("kernel-obs", "net", net_record(t=t)), mk("kernel-obs", "net", net_record("198.51.100.7", 22, "acceptor", t=t)),
                    mk("kernel-obs", "watch", watch_record(t=t)), mk("kernel-obs", "listen", listen_record(t=t)),
                    mk("kernel-obs", "socket", socket_record(t=t))],
        "process": [mk("kernel-obs-lineage", "proc", r) for r in proc_session(t)],
        "block": [mk("app-sandbox-audit", "deny", deny_record("exec", path="/usr/bin/id", t=t)),
                  mk("app-sandbox-audit", "deny", deny_record("connect", address="8.8.8.8", port=53, t=t)),
                  mk("app-sandbox-audit", "deny", deny_record("create", name="web.php", parent="html", count=3, t=t)),
                  mk("app-sandbox-audit", "deny", deny_record("socket", family=17, socket_type=3, sandboxes=3, t=t))],
        "dns": [mk("kernel-obs", "dns", dns_record(t=t))],
        "upatch": [contract_inventory(host, e, t) for e in INVENTORY] + [contract_inventory(host, {**INVENTORY[0], "name": "web-java-agent", "type": "java", "payload_type": "java", "loaded": False}, t)],
        "privilege": [mk("kernel-obs", "priv", priv_record(t=t)),
                      mk("kernel-obs", "priv", priv_record("mprotect_exec", "python3", 1600, 1000, 1000, 5, "4096", "anonymous", t=t))],
        "file": [mk("kernel-obs", "file", file_record(t=t)), mk("kernel-obs", "file", file_record("/home/scott/.ssh/authorized_keys", "w", t=t))],
    }


if __name__ == "__main__":
    print(json.dumps(contract_set()["network"][2], indent=1)[:900])


def otlp_set(host="shirudo-replay", t=None):
    """The same events as contract_set(), as the OTLP requests a target would POST (several records per snapshot)."""
    t = time.time() if t is None else t
    snap = lambda up, m, recs: otlp_snapshot(host, up, m, snapshot_body(up, m, recs, t), t)  # noqa: E731
    return [
        otlp_keepalive(host, keepalive_body(), t),
        otlp_keepalive(host, keepalive_body(verdict="tampered", cond=5461 | (3 << 2), flags=0b100,
                                            tamper=[BASELINE_TAMPER[0] + 4] + BASELINE_TAMPER[1:]), t, verdict="tampered"),
        snap("kernel-obs", "exec", [exec_record(t=t), exec_record("bash", "/usr/bin/bash", 900, 1000, 1000, interpreter=True, cap="0", t=t, idx=2)]),
        snap("kernel-obs", "net", [net_record(t=t), net_record("198.51.100.7", 22, "acceptor", t=t, idx=2)]),
        snap("kernel-obs", "watch", [watch_record(t=t)]),
        snap("kernel-obs", "listen", [listen_record(t=t)]),
        snap("kernel-obs", "socket", [socket_record(t=t)]),
        snap("kernel-obs", "dns", [dns_record(t=t)]),
        snap("app-sandbox-audit", "deny", [deny_record("exec", path="/usr/bin/id", t=t), deny_record("connect", address="8.8.8.8", port=53, t=t),
                                        deny_record("create", name="web.php", parent="html", count=3, t=t), deny_record("socket", family=17, socket_type=3, sandboxes=3, t=t)]),
        snap("kernel-obs", "priv", [priv_record(t=t), priv_record("mprotect_exec", "python3", 1600, 1000, 1000, 5, "4096", "anonymous", t=t, idx=2)]),
        snap("kernel-obs", "file", [file_record(t=t), file_record("/home/scott/.ssh/authorized_keys", "w", t=t, idx=2)]),
        snap("kernel-obs-lineage", "proc", proc_session(t)),
        otlp_inventory(host, inventory_body(), t),
        snap("kernel-obs", "exec", []),  # an idle interval: must produce no documents
    ]
