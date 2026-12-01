#!/usr/bin/env python3
"""Generate rules/*.json (detection-engine API bodies) for the Shirudo integration. Idempotent; overwrites rules/shi-*.json.

Rules fall in three groups:
  blocks   what Shirudo's guards refused: counter rises, verdicts, silence
  hunts    what kernel-obs observed: metadata service, credential anomalies, ptrace, raw sockets, sensitive writes
  health   whether the telemetry itself can be trusted: table overflow
"""
import hashlib
import json
from pathlib import Path

from gen_package import INTEGRITY, TAMPER, snake

OUT = Path(__file__).resolve().parent.parent / "rules"
ASSETS = Path(__file__).resolve().parent.parent / "package" / "shirudo" / "kibana" / "security_rule"
VERSIONS = OUT / "versions.json"
REF = "https://docs.shirudo.dev/security/tamper-counters.html"


def tech(tid, name, tactic_id, tactic_name, sub=None):
    t = {"id": tid, "name": name, "reference": f"https://attack.mitre.org/techniques/{tid}/"}
    if sub:
        t["subtechnique"] = [{"id": sub[0], "name": sub[1], "reference": f"https://attack.mitre.org/techniques/{sub[0].replace('.', '/')}/"}]
    return {"framework": "MITRE ATT&CK", "tactic": {"id": tactic_id, "name": tactic_name,
            "reference": f"https://attack.mitre.org/tactics/{tactic_id}/"}, "technique": [t]}


def base(rid, name, desc, sev, risk, query, kind="query", index=None, interval="1m", frm="now-6m", threat=None, suppress=None,
         note="", fp=None, tags=None):
    r = {"rule_id": rid, "name": f"Shirudo · {name}", "description": desc, "type": kind, "query": query, "severity": sev,
         "risk_score": risk, "interval": interval, "from": frm, "to": "now", "enabled": True, "author": ["Shirudo Elastic integration"],
         "license": "Apache-2.0", "references": [REF], "false_positives": fp or [], "max_signals": 100, "version": 1,
         "tags": ["Shirudo", "Data Source: Shirudo", "Domain: Endpoint", "OS: Linux", "Use Case: Threat Detection"] + (tags or []),
         "threat": threat or [], "note": note}
    if kind == "esql":
        r["language"] = "esql"
    else:
        r["language"] = "kuery"
        r["index"] = index
    if suppress:
        r["alert_suppression"] = {"group_by": suppress[0], "duration": {"value": suppress[1], "unit": "m"},
                                  "missing_fields_strategy": "suppress"}
    return r


LOW_SIGNAL = ("LoadNotLoader", "BpfCommand", "MapCreate", "ObjGet")   # what an unsigned BPF agent (Defend, Falco, Tetragon, Cilium) trips on every start


def rises(counters, field, label):
    """ES|QL that lists which counters of the given subset rose between the 5-30 minute baseline and the last 5 minutes of one boot.
    The baseline test uses the field's total, so a boot stays quiet until it has 5 minutes of history; the rise is the sum over the subset only."""
    aggs = ["older = MAX(shirudo.%s.total) WHERE @timestamp < NOW() - 5 minutes" % field,
            "last_seen = MAX(@timestamp)"]
    for c in counters:
        x = snake(c)
        aggs.append(f"o_{x} = MAX(shirudo.{field}.{x}) WHERE @timestamp < NOW() - 5 minutes")
        aggs.append(f"n_{x} = MAX(shirudo.{field}.{x}) WHERE @timestamp >= NOW() - 5 minutes")
    delta = " + ".join(f"COALESCE(n_{snake(c)}, o_{snake(c)}, 0) - COALESCE(o_{snake(c)}, 0)" for c in counters)
    parts = [f'CASE(n_{snake(c)} > o_{snake(c)}, CONCAT("{c}+", TO_STRING(n_{snake(c)} - o_{snake(c)}), " "), "")' for c in counters]
    chunks = [f"CONCAT({', '.join(parts[i:i + 16])})" for i in range(0, len(parts), 16)]
    return ("FROM logs-shirudo.health-*\n"
            f"| WHERE @timestamp >= NOW() - 30 minutes AND shirudo.{field}.total IS NOT NULL\n"
            "| STATS " + ",\n        ".join(aggs) + "\n  BY host.name, host.boot.id\n"
            "| WHERE older IS NOT NULL\n"
            f"| EVAL refusals_added = {delta}\n"
            "| WHERE refusals_added > 0\n"
            f"| EVAL {label} = TRIM({chunks[0] if len(chunks) == 1 else 'CONCAT(' + ', '.join(chunks) + ')'})\n"
            f"| KEEP host.name, host.boot.id, refusals_added, {label}, last_seen")


SETUP = ("Install the **Shirudo** integration (the package that ships this rule) so the `logs-shirudo.*` data streams, mappings and ECS pipelines exist, then point "
         "your Shirudo targets at an OpenTelemetry Collector (contrib build) using the reference config in the integration's documentation. Process lineage "
         "(Session View) needs the `kernel-obs-lineage` upatch; sandbox refusals need `app-sandbox-audit`.")
KEEP = ("author", "description", "false_positives", "from", "interval", "language", "license", "name", "note", "query", "references", "risk_score",
        "severity", "tags", "threat", "type", "index", "alert_suppression", "max_signals")


def asset_id(rule_id: str) -> str:
    """Rules deployed as custom rules by API are shi-*; the packaged (prebuilt) ones are shirudo-*, so both can exist while one replaces the other."""
    return "shirudo-" + rule_id[len("shi-"):]


def write_assets(rules):
    """One security-rule saved object per rule under package/shirudo/kibana/security_rule/<rule_id>_<version>.json. The version bumps by itself when a rule's
    content changes (rules/versions.json keeps the hash), so a changed rule reaches Kibana as an upgrade of an installed prebuilt rule."""
    ASSETS.mkdir(parents=True, exist_ok=True)
    for old in ASSETS.glob("shirudo-*.json"):
        old.unlink()
    state = json.loads(VERSIONS.read_text()) if VERSIONS.exists() else {}
    for r in rules:
        rid = asset_id(r["rule_id"])
        attrs = {k: r[k] for k in KEEP if k in r}
        attrs.update({"rule_id": rid, "related_integrations": [{"package": "shirudo", "version": "^0.1.0"}], "required_fields": [], "setup": SETUP})
        digest = hashlib.sha256(json.dumps(attrs, sort_keys=True).encode()).hexdigest()[:16]
        prev = state.get(rid)
        version = 1 if not prev else (prev["version"] if prev["hash"] == digest else prev["version"] + 1)
        state[rid] = {"hash": digest, "version": version}
        attrs["version"] = version
        obj = {"id": f"{rid}_{version}", "type": "security-rule", "attributes": attrs, "references": [],
               "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "10.4.0"}
        (ASSETS / f"{rid}_{version}.json").write_text(json.dumps(obj, indent=2) + "\n")
    VERSIONS.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    print("wrote", len(rules), "security_rule assets to", ASSETS)


# Triage notes and false-positive guidance for rules whose definition above has none. (note, false_positives)
TRIAGE = {
    "shi-integrity-refusals-rose": (
        "## Triage\n- `refused_by` names the integrity counters that rose and by how many (for example `DevMem+1 ModuleSignature+2`).\n"
        "- These are refusals of operations that change or read the running kernel: unsigned modules, /dev/mem, kexec, MSR, PCI and I/O-port access, debugfs, kcore, "
        "`bpf_probe_write_user`. Nothing was changed; something on the host asked. Look at its process sessions around `last_seen` to find what.\n"
        "- A host that asks in every window is a misconfigured tool or something probing the lockdown.",
        ["Hardware or diagnostic tools run by an operator (firmware utilities, tools that read ACPI tables or /dev/mem) can trip these counters."]),
    "shi-verdict-degraded": (
        "## Triage\n- Open the host's latest keepalive: its seven conditions (LSM, keyring, chain, upatches, TPM, config, XDP) show which one is at WARN.\n"
        "- `init-pending` and `reboot-pending` mean a configuration activation is waiting for a reboot and clear by themselves afterwards.\n"
        "- Not an incident on its own; compare with *Host verdict is tampered or LSM is off* (critical).",
        ["A planned configuration change waiting for a reboot."]),
    "shi-keepalive-silent": (
        "## Triage\n- Check the host first: is it up, is Shirudo's export timer running, can it reach the collector (TLS 1.3 with a post-quantum key exchange), and is the collector up?\n"
        "- One silent host among healthy ones may have been stopped on purpose: telemetry is the target's own account and root can stop it.\n"
        "- The whole fleet going silent at once points at the collector or the network.",
        ["Planned reboots and maintenance. A collector restart silences every host for its duration."]),
    "shi-imds-access": (
        "## Triage\n- `process.name`, the pid and `destination.ip` say who. Look the same pid up in `logs-shirudo.process-*` (Session View) for its command line and session.\n"
        "- Cloud agents and SDKs read the metadata service at start-up; an interactive shell or a web application worker doing it is the concern.\n"
        "- Work out what the instance role can reach, and rotate its credentials if the access was not expected.", None),
    "shi-cred-anomaly": (
        "## Triage\n- A task gained root credentials with no exec or setuid to account for it, the signature of a kernel privilege-escalation exploit.\n"
        "- Look at the process and the session it ran in during the minutes before, and compare the host's kernel with the *Shirudo — CVE exposure* dashboard.\n"
        "- Treat it as an incident until explained: root on this host may now belong to someone else.",
        ["Unusual credential handling by container runtimes or other privileged system software can look like this: review the process before dismissing."]),
    "shi-ptrace-attach": (
        "## Triage\n- `process.name` is the tracer. Check what it attached to: processes that hold credentials (sshd, a shell with agent forwarding, a browser) matter most.\n"
        "- A debugger run by an operator at the same time is the common explanation: compare with the session in Session View.\n"
        "- A tracer that is not a debugger (curl, python, a binary from /tmp) deserves a closer look.", None),
    "shi-kernel-load": (
        "## Triage\n- `shirudo.privilege.kind` says what happened: `module_request`, `kernel_read_file` or `kernel_load_data`.\n"
        "- On a Shirudo host unsigned modules are refused (and counted by *Blocked a change to the running kernel*); a signed one still deserves an explanation if nobody installed a driver.\n"
        "- One hit per upatch load on the target is expected (`kernel_load_data`).", None),
    "shi-sensitive-file-write": (
        "## Triage\n- `file.path` and `process.name` say who wrote what. A package manager or `useradd` during provisioning is expected; `bash` or `python` writing `authorized_keys` "
        "right after an unusual login is persistence.\n- Check the session in `logs-shirudo.process-*` (same host, same time) for the login and the commands around it.\n"
        "- Review the file's current content on the host.", None),
    "shi-raw-socket": (
        "## Triage\n- `process.name`, the pid and the session show who. `tcpdump`, DHCP clients and monitoring agents are expected; an unexpected binary opening a packet socket is "
        "sniffing or running its own network stack.\n- `shirudo.socket.family` says `packet` or `xdp`.", None),
    "shi-table-overflow": (
        "## Triage\n- `shirudo.map.name` names the table that lost records; `shirudo.interval.overflow`, `lost` and `dropped` say how: refused allocations, an unfinished export, or "
        "records dropped to stay under the 1 MiB OTLP limit.\n- Records for that window are missing. An attacker can create this blind spot on purpose by flooding distinct "
        "executables or peers, so look at what the host was doing then.\n- Busy hosts: raise `map_export.log_record_max_bytes` in the signed config (at most 8 MiB).",
        ["A busy host that legitimately exceeds the per-snapshot limit (about 640 process records per 5 seconds)."]),
    "shi-proc-imds-cmdline": (
        "## Triage\n- `process.command_line` and the Session View show who ran it and from which login.\n"
        "- Provisioning scripts read the metadata service by hand too; an interactive session doing it is the concern.\n"
        "- Pair it with *Process contacted the cloud metadata service* for the connection itself.",
        ["Provisioning and bootstrap scripts that call the metadata service from the command line."]),
    "shi-proc-exec-from-tmp": (
        "## Triage\n- `process.executable`, its parent and the Session View show how it got there: a download followed by an exec is the pattern.\n"
        "- Inspect the file while it still exists; droppers often remove themselves.\n- Build tools and installers on developer hosts run from temporary directories routinely.", None),
    "shi-proc-reverse-shell": (
        "## Triage\n- The Session View shows the shell, its parent and what ran before and after: how the attacker got in and what they did next.\n"
        "- Find the destination in `logs-shirudo.network-*` for the same host and time.\n- Treat it as an incident and contain the host through your usual process, outside this integration.",
        ["Administration scripts that use bash's /dev/tcp for port checks or health probes."]),
    "shi-cve-inventory-mismatch": (
        "## Triage\n- `exposure.py` recomputes the digest of the host's exported upatch list (SHA256 over the name-sorted `<payload sha256> <name>` listing) and compares it with the "
        "`set_sha256` in the host's own keepalive.\n- A persistent mismatch is a broken or stopped exporter, or a list that is not true.\n"
        "- Until it verifies, the host's CVE verdicts read `unknown`.",
        ["The inventory exporter timer is not installed or has stopped on that host (`inventory_install.sh`)."]),
    "shi-cve-validation-unexpected": (
        "## Triage\n- `shirudo.validation.result`: `SAFE` with the blocker loaded can simply mean the kernel is not vulnerable (outside the CVE's range); `UNSUPPORTED` and `ERROR` mean the "
        "reproducer could not run.\n- Compare with the same host's run before the blocker was loaded.\n- Only CVE-2026-31431 has a reproducer today.",
        ["A kernel outside the CVE's affected range: the reproducer prints SAFE with or without the blocker."]),
}


def main():
    OUT.mkdir(exist_ok=True)
    for old in OUT.glob("shi-*.json"):
        old.unlink()
    rules = []
    imp = tech("T1562", "Impair Defenses", "TA0005", "Defense Evasion")
    rules.append(base(
        "shi-guard-refusals-rose", "Guard blocked a tamper attempt",
        "A counter of Shirudo's tamper guards rose on a host whose telemetry was already flowing: something on the host tried an "
        "operation the guards refused (loading unsigned BPF, writing a protected map, touching the sealed keyring, unmounting the "
        "private bpffs, tampering with pins or the TPM register). `refused_by` names each counter and how many refusals it added. Refused loads of ordinary BPF "
        "programs are the next rule's business: unsigned BPF agents trip those routinely. "
        "The counters are cumulative per boot, so the rule compares the last 5 minutes with the 25 minutes before it, per boot.",
        "high", 73, rises([c for c in TAMPER if c not in LOW_SIGNAL], "tamper", "refused_by"), kind="esql", interval="1m", frm="now-35m", threat=[imp],
        suppress=(["host.name"], 10),
        note="## Triage\n- `refused_by` lists the guards and the number of refusals added in the window.\n- Open the host's health "
             "keepalives and its `shirudo.upatch` activity around `last_seen`.\n- A rise of `LoadNotLoader` right after boot is a BPF "
             "agent or systemd unit trying to load unsigned programs; confirm what it was before closing.\n"
             "- Telemetry is the target's own account: confirm with `shirudo attest` before treating the host as clean.",
        fp=["An administrator working on the sealed state through shirudo itself (key or tree operations) can touch these guards."],
        tags=["Use Case: Defense Impairment"]))
    rules.append(base(
        "shi-bpf-loads-refused", "Shirudo refused BPF program loads",
        "Something tried to load an unsigned BPF program, or to run bpf() commands Shirudo has not classified, and was refused. Shirudo's lockdown means only signed upatches run BPF, "
        "so any BPF-based agent on the host cannot work: it fails and usually retries. Measured with Elastic Defend on a test target: its host-isolation component loads a kprobe "
        "at start, is refused (`-EACCES`), exits with status 37, and systemd restarts it 16 times, about 118 LoadNotLoader and 50 BpfCommand refusals in ten minutes, and the agent "
        "reports DEGRADED. `refused_by` names the counters.",
        "medium", 47, rises(LOW_SIGNAL, "tamper", "refused_by"), kind="esql", interval="1m", frm="now-35m",
        threat=[tech("T1014", "Rootkit", "TA0005", "Defense Evasion")], suppress=(["host.name"], 30),
        note="## Triage\n- A steady cadence (the same few counters rising in every window) is almost always a **crash-looping BPF agent**: check `systemctl status ElasticEndpoint falco tetragon`, "
             "cilium and anything that ships eBPF. It cannot run on a Shirudo-enforcing host by design; remove it or ship its function as a signed upatch.\n"
             "- An irregular burst, or one that follows a login you do not recognise, is how a BPF rootkit or a tracing tool shows up: look at the host's process sessions around `last_seen`.\n"
             "- Shirudo itself stays `ok`; the refusals are the lockdown working.",
        fp=["Elastic Defend, Falco, Tetragon, Cilium, bcc/bpftrace and any other unsigned BPF tool: refused on every start, retried by their supervisors."],
        tags=["Use Case: Asset Visibility", "Use Case: Policy Violation"]))
    rules.append(base(
        "shi-integrity-refusals-rose", "Blocked a change to the running kernel",
        "An integrity counter rose: something tried to change or read the running kernel through a path Shirudo's lockdown refuses "
        "(unsigned module, /dev/mem, kexec, MSR or PCI access, debugfs, kcore, bpf_probe_write_user...).",
        "critical", 99, rises(INTEGRITY, "integrity", "refused_by"), kind="esql", interval="1m", frm="now-35m", threat=[imp],
        suppress=(["host.name"], 10), tags=["Use Case: Defense Impairment"]))
    rules.append(base(
        "shi-verdict-tampered", "Host verdict is tampered or LSM is off",
        "The host's own status keepalive reports `tampered` or `lsm-off`: the measured chain no longer matches, the keyring is not "
        "sealed, or the LSM link is gone. Shirudo's enforcement may no longer hold on this host.",
        "critical", 99, 'shirudo.health.verdict : ("tampered" or "lsm-off")', index=["logs-shirudo.health-*"], threat=[imp],
        suppress=(["host.name"], 15),
        note="Follow Shirudo's incident-tampered runbook: do not trust anything the host reports, verify with `shirudo attest verify` "
             "from the operator host."))
    rules.append(base(
        "shi-verdict-degraded", "Host verdict is degraded or pending",
        "The keepalive reports `degraded`, `init-pending` or `reboot-pending`: a condition is at WARN or a config activation waits for a reboot.",
        "low", 21, 'shirudo.health.verdict : ("degraded" or "init-pending" or "reboot-pending")', index=["logs-shirudo.health-*"],
        suppress=(["host.name", "shirudo.health.verdict"], 60), tags=["Use Case: Asset Visibility"]))
    rules.append(base(
        "shi-keepalive-silent", "Host stopped sending Shirudo keepalives",
        "A host that reported in the last day sent no keepalive for 10 minutes: it is down, its timer or network path is broken, or an "
        "attacker with root stopped the export. A rule cannot match an event that never arrives, so this compares the last keepalive "
        "of every known host with the clock. Keepalives wait up to 30 s for the config lock during a tree sync; size the threshold to your syncs.",
        "medium", 47,
        "FROM logs-shirudo.health-*\n| WHERE @timestamp > NOW() - 1 day\n| STATS last_seen = MAX(@timestamp) BY host.name\n"
        "| WHERE last_seen < NOW() - 10 minutes\n| KEEP host.name, last_seen",
        kind="esql", interval="5m", frm="now-1d", threat=[imp], suppress=(["host.name"], 60),
        tags=["Use Case: Asset Visibility"]))
    rules.append(base(
        "shi-imds-access", "Process contacted the cloud metadata service",
        "kernel-obs recorded a process reaching the instance metadata address (169.254.169.254 / fd00:ec2::254). On a host that "
        "does not expect it this is the first step of credential theft from the instance role.",
        "medium", 47, 'event.action : "watchlist_connect" and shirudo.watch.category : "cloud-metadata"',
        index=["logs-shirudo.network-*"], threat=[tech("T1552", "Unsecured Credentials", "TA0006", "Credential Access",
                                                        ("T1552.005", "Cloud Instance Metadata API"))],
        suppress=(["host.name", "process.pid"], 30), frm="now-7m",
        fp=["Cloud agents, SDKs and instance bootstrap tooling read the metadata service by design."]))
    rules.append(base(
        "shi-cred-anomaly", "Process holds root with nothing to explain it",
        "kernel-obs saw a task gain root credentials without an exec or setuid that accounts for it: a credential anomaly, the "
        "signature of a kernel privilege-escalation exploit.",
        "high", 73, 'shirudo.privilege.kind : "cred_anomaly"', index=["logs-shirudo.privilege-*"], frm="now-7m",
        threat=[tech("T1068", "Exploitation for Privilege Escalation", "TA0004", "Privilege Escalation")],
        suppress=(["host.name", "process.name"], 30)))
    rules.append(base(
        "shi-ptrace-attach", "Process attached to another with ptrace",
        "A process attached to another with ptrace: debuggers do this, so do credential dumpers and code injectors.",
        "medium", 47, 'shirudo.privilege.kind : "ptrace_attach"', index=["logs-shirudo.privilege-*"], frm="now-7m",
        threat=[tech("T1055", "Process Injection", "TA0005", "Defense Evasion", ("T1055.008", "Ptrace System Calls"))],
        suppress=(["host.name", "process.name"], 30), fp=["Debuggers and tracers (gdb, strace) used by an operator."]))
    rules.append(base(
        "shi-kernel-load", "Kernel module or kernel data loaded",
        "kernel-obs recorded a kernel module request, a kernel file read or a kernel data load: persistence in the kernel, or a "
        "driver the host did not have before.",
        "medium", 47, 'shirudo.privilege.kind : ("module_request" or "kernel_load_data" or "kernel_read_file")',
        index=["logs-shirudo.privilege-*"], frm="now-7m",
        threat=[tech("T1547", "Boot or Logon Autostart Execution", "TA0003", "Persistence", ("T1547.006", "Kernel Modules and Extensions"))],
        suppress=(["host.name", "shirudo.privilege.kind"], 60), fp=["Firmware and driver loads at boot or on device hot-plug.", "Loading or replacing a Shirudo upatch reads kernel data itself (kernel_load_data); expect one hit per load on the target."]))
    rules.append(base(
        "shi-sensitive-file-write", "Credential or persistence file opened for writing",
        "A process opened a watched credential or persistence file (authorized_keys, sudoers, shadow, private keys, .netrc, "
        ".git-credentials...) for writing.",
        "high", 73, 'event.category : "file" and shirudo.file.mode : ("w" or "rw")', index=["logs-shirudo.file-*"], frm="now-7m",
        threat=[tech("T1098", "Account Manipulation", "TA0003", "Persistence", ("T1098.004", "SSH Authorized Keys"))],
        suppress=(["host.name", "file.path"], 30), fp=["Package managers, useradd/passwd and configuration management."]))
    rules.append(base(
        "shi-raw-socket", "Packet or XDP socket created",
        "A process created an AF_PACKET or AF_XDP socket: packet capture, or a custom network stack.",
        "medium", 47, 'shirudo.socket.operation : "create" and shirudo.socket.family : ("packet" or "xdp")',
        index=["logs-shirudo.network-*"], frm="now-7m",
        threat=[tech("T1040", "Network Sniffing", "TA0006", "Credential Access")],
        suppress=(["host.name", "process.pid"], 30), fp=["tcpdump, DHCP clients and network monitoring agents."]))
    rules.append(base(
        "shi-table-overflow", "Telemetry table overflowed",
        "A kernel-obs table refused allocations, an export was left unfinished, or the decoder had to drop records to stay under the 1 MiB record limit: records were lost, a blind spot an "
        "attacker can create on purpose by flooding distinct executables or peers.",
        "medium", 47, "shirudo.interval.overflow > 0 or shirudo.interval.lost > 0 or shirudo.interval.dropped > 0", index=["logs-shirudo.*"], frm="now-7m",
        threat=[imp], suppress=(["host.name", "shirudo.map.name"], 30), tags=["Use Case: Asset Visibility"]))
    # ---- process lineage rules: their alerts carry process.entry_leader.* so the alert opens in Session View
    pidx = ["logs-shirudo.process-*"]
    sv = "\n\nOpen the alert's **Session View** tab to see the whole session around this process: how the user got in (entry leader), the shell, and every command before and after."
    rules.append(base(
        "shi-proc-imds-cmdline", "Command line targets the cloud metadata service",
        "A process was started with the instance metadata address (169.254.169.254) in its arguments: a user or script reading instance "
        "role credentials by hand. Unlike the network watch-list rule, this one knows the full command line and the session it ran in." + sv,
        "high", 73, 'event.action : "exec" and process.command_line : *169.254.169.254*', index=pidx, frm="now-7m",
        threat=[tech("T1552", "Unsecured Credentials", "TA0006", "Credential Access", ("T1552.005", "Cloud Instance Metadata API"))],
        suppress=(["host.name", "process.entry_leader.entity_id"], 30)))
    rules.append(base(
        "shi-proc-exec-from-tmp", "Program executed from a world-writable directory",
        "A process was executed from /tmp, /var/tmp or /dev/shm: where droppers and exploit payloads usually run from." + sv,
        "medium", 47, 'event.action : "exec" and process.executable : (/tmp/* or /var/tmp/* or /dev/shm/*)', index=pidx, frm="now-7m",
        threat=[tech("T1059", "Command and Scripting Interpreter", "TA0002", "Execution")],
        suppress=(["host.name", "process.executable"], 30), fp=["Installers and build tools that run from a temporary directory."]))
    rules.append(base(
        "shi-proc-reverse-shell", "Shell with a network redirect on its command line",
        "A process command line contains /dev/tcp/ or /dev/udp/, the bash idiom for a reverse shell or a raw connection." + sv,
        "high", 73, 'event.action : "exec" and process.command_line : (*dev/tcp/* or *dev/udp/*)', index=pidx, frm="now-7m",
        threat=[tech("T1059", "Command and Scripting Interpreter", "TA0002", "Execution", ("T1059.004", "Unix Shell"))],
        suppress=(["host.name", "process.entry_leader.entity_id"], 30)))
    rules.append(base(
        "shi-sandbox-denied", "Sandbox blocked an operation",
        "app-sandbox refused an operation of a sandboxed application: it tried to run a program, reach an address, open a raw socket or create, rename "
        "or write a file its policy forbids. For a web application this is what an attacker with code execution does first (run a shell, write a web "
        "shell, phone home), and it was stopped. `shirudo.deny.target` names what was refused and `shirudo.deny.sandbox_names` the policy. "
        "Shirudo itself emits nothing on a refusal; these records come from the audit fork of app-sandbox.",
        "high", 73, 'event.provider : "app-sandbox-audit" and event.outcome : "failure"', index=["logs-shirudo.block-*"], frm="now-7m",
        threat=[tech("T1190", "Exploit Public-Facing Application", "TA0001", "Initial Access")],
        suppress=(["host.name", "shirudo.deny.operation", "process.name"], 30),
        note="## Triage\n- The process and its parent in the alert are the sandboxed application; look up its session in Session View when the host also runs "
             "kernel-obs-lineage.\n- A refused `exec` or `create` of a script file right after a request to the application is the classic web-shell sequence.\n"
             "- Nothing was executed or written: the refusal is the whole event. Check whether the application ran the same operation successfully before the sandbox loaded.",
        fp=["A legitimate application behaviour the policy has not allowed yet: add it to sandbox.toml and re-sign."], tags=["Use Case: Defense Impairment"]))
    # ---- CVE exposure rules: read the documents exposure.py and validate_cve.py write (logs-shirudo.exposure-*, logs-shirudo.validation-*)
    eidx, exploit = ["logs-shirudo.exposure-*"], tech("T1068", "Exploitation for Privilege Escalation", "TA0004", "Privilege Escalation")
    cvetag = ["Use Case: Vulnerability"]
    rules.append(base(
        "shi-cve-shield-failing", "Exploit got through a loaded blocker",
        "A reproducer for a CVE ran on a canary host while a Shirudo blocker for that CVE was loaded, and the exploit worked. The blocker is not stopping it on this "
        "host: the host is exploitable until it is patched, whatever its inventory says.",
        "critical", 99, 'shirudo.exposure.verdict : "shield_failing"', index=eidx, interval="5m", frm="now-12m", threat=[exploit],
        suppress=(["host.name", "vulnerability.id"], 60), tags=cvetag,
        note="## Triage\n- `shirudo.exposure.reason` names the blocker and the run. The raw run is in `logs-shirudo.validation-*` (same host and CVE).\n"
             "- A blocker covers only the paths it names; check whether the vendor's reproducer exercises a path the blocker does not.\n- Patch the kernel; do not rely on the shield."))
    rules.append(base(
        "shi-cve-kev-exposed", "Known-exploited CVE with no working shield",
        "A CVE on CISA's Known Exploited Vulnerabilities list applies to this host's kernel (by NVD's version ranges) and nothing that prevents it is loaded: no blocker, the "
        "claimed shield is not loaded, is excluded by its selector, or the host reports tampering. `shirudo.exposure.reason` says which.",
        "high", 73, 'shirudo.exposure.kev : true and shirudo.exposure.verdict : ("exposed" or "shield_untrusted")', index=eidx, interval="5m", frm="now-12m",
        threat=[exploit], suppress=(["host.name", "vulnerability.id"], 240), tags=cvetag,
        note="## Triage\n- KEV means exploitation has been seen in the wild; `shirudo.exposure.kev_due` is CISA's remediation date.\n- Version ranges are upstream facts; a vendor kernel may "
             "carry a backport. Run `validate_cve.py` on a canary host of the same build to find out.\n- `shirudo.exposure.protection_state` says why the shield does not count.",
        fp=["A distro kernel with a backported fix reads as in range here: the reproducer on a canary of the same build settles it."]))
    rules.append(base(
        "shi-cve-inventory-mismatch", "Host's shield inventory does not match its keepalive",
        "For 15 minutes every exposure run found that the list of loaded upatches the host exported does not hash to the set digest its own keepalive carries. Either the host loads "
        "and unloads upatches the exporter has not caught up with, the exporter is broken, or something is reporting a list that is not true. Until it matches, what the host "
        "has loaded is unknown and its CVE verdicts read `unknown`.",
        "medium", 47,
        "FROM logs-shirudo.exposure-*\n| WHERE @timestamp > NOW() - 15 minutes AND shirudo.exposure.health.age_s < 300\n"
        "| STATS runs = COUNT_DISTINCT(shirudo.exposure.run_id), unverified = COUNT_DISTINCT(shirudo.exposure.run_id) WHERE shirudo.exposure.inventory.verified == false,\n"
        "        last_seen = MAX(@timestamp) BY host.name\n| WHERE runs >= 3 AND unverified == runs\n| KEEP host.name, runs, unverified, last_seen",
        kind="esql", interval="5m", frm="now-20m", threat=[imp], suppress=(["host.name"], 60), tags=cvetag))
    rules.append(base(
        "shi-cve-validation-unexpected", "Reproducer did not confirm the blocker",
        "A reproducer ran on a canary host with a blocker for the CVE loaded, and did not report BLOCKED (SAFE, UNSUPPORTED or an error). The shield is loaded but "
        "did not refuse what it is meant to refuse, so its claim is unconfirmed on this host.",
        "medium", 47, 'shirudo.validation.shield_state : "loaded" and shirudo.validation.result : ("SAFE" or "UNSUPPORTED" or "ERROR")',
        index=["logs-shirudo.validation-*"], interval="5m", frm="now-12m", threat=[exploit], suppress=(["host.name", "vulnerability.id"], 240), tags=cvetag))
    rules.append(base(
        "shi-cve-exposure-stale", "CVE exposure job stopped",
        "No exposure run has written documents for 15 minutes in a namespace that had them in the last day. The dashboard would keep showing the last verdicts as if they were current.",
        "medium", 47,
        "FROM logs-shirudo.exposure-*\n| WHERE @timestamp > NOW() - 1 day AND data_stream.namespace != \"sim\"\n"
        "| STATS last_run = MAX(@timestamp) BY data_stream.namespace\n| WHERE last_run < NOW() - 15 minutes\n| KEEP data_stream.namespace, last_run",
        kind="esql", interval="5m", frm="now-1d", suppress=(["data_stream.namespace"], 60), tags=cvetag,
        note="Restart it with `python3 scripts/exposure.py --loop 300` (or `jobs.sh start`). The simulated namespace is excluded on purpose."))
    rules.append(base(
        "shi-cve-advisory-stale", "CVE advisory data is stale",
        "The NVD, CISA KEV and EPSS data the exposure verdicts rest on was fetched more than 48 hours ago. A CVE added to KEV since then is not reflected.",
        "low", 21,
        "FROM logs-shirudo.exposure-*\n| WHERE @timestamp > NOW() - 1 hour AND data_stream.namespace != \"sim\"\n"
        "| STATS fetched = MAX(shirudo.exposure.advisory_fetched)\n| WHERE fetched < NOW() - 48 hours\n| KEEP fetched",
        kind="esql", interval="30m", frm="now-1h", suppress=(["fetched"], 720), tags=cvetag,
        note="Run `python3 scripts/advisories.py --force`; `exposure.py` reads the refreshed cache on its next run."))
    for r in rules:
        note, fp = TRIAGE.get(r["rule_id"], ("", None))
        if note and not r["note"]:
            r["note"] = note
        if fp and not r["false_positives"]:
            r["false_positives"] = fp
    for r in rules:
        (OUT / f"{r['rule_id']}.json").write_text(json.dumps(r, indent=2) + "\n")
    print("wrote", len(rules), "rules to", OUT)
    write_assets(rules)


def check_queries():
    """Run every generated ES|QL rule query against the cluster: a rule that cannot parse fails silently at run time."""
    import demolib as L
    bad = 0
    for f in sorted(OUT.glob("shi-*.json")):
        r = json.loads(f.read_text())
        if r.get("type") != "esql":
            continue
        try:
            L.esql(r["query"])
            print(f"  ok   {r['rule_id']}")
        except RuntimeError as e:
            bad += 1
            print(f"  FAIL {r['rule_id']}: {str(e)[:200]}")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    if "--check" in __import__("sys").argv:
        check_queries()
    main()
