#!/usr/bin/env python3
"""Generate the boilerplate of the `shirudo` Fleet integration: manifests, field definitions, build config.

Pipelines, tests, docs and dashboards are hand-written under package/shirudo/ and never touched here.
Run:  python3 gen_package.py      (idempotent; overwrites only the files it owns)
"""
import re
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent / "package" / "shirudo"
ECS_REF = "git@v9.5.0"
REPO_URL = "https://github.com/ScottElastic/shirudo-elastic"      # where the project lives; change here and in README.md if it moves

TAMPER = ("LoadNotLoader LoadUnsigned LoadUnverified LoadKeyringKind LoadKeyring MapCreate MapWrite MapFdWrite ProgRun "
          "ProgAttach ObjPin BpfCommand ExeIdentity KeyringWrite PinUnlink PinRename PinXattr BpffsUmount BpffsUmountAbove "
          "BpffsMount SealWrite SealUnlink SealRename SealSetattr SealXattr SealLabel SealPtrace SealPerf ExecTraced "
          "SealEntry PerfAttach PinEntry SealCopyUp Kexec TpmExtend TpmWrite ObjGet SealSignal SealCoreDump SealUprobe "
          "XattrHandle ExecShared SealRlimit").split()
INTEGRITY = ("ModuleSignature DevMem EfiTest KexecSignature PciAccess IoPort Msr AcpiTables DeviceTree PcmciaCis "
             "Tiocsserial ModuleParameters Mmiotrace Debugfs XmonWrite BpfWriteUser DbgWriteKernel RtasErrorInjection "
             "XenUserActions Kcore HibernateLocation Other").split()


def snake(s: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", s).lower()


def fld(name, typ, desc, **kw):
    d = {"name": name, "type": typ, "description": desc}
    d.update(kw)
    return d


def ext(*names):
    return [{"name": n, "external": "ecs"} for n in names]


COMMON_ECS = ["event.kind", "event.category", "event.type", "event.action", "event.outcome", "event.provider",
              "event.start", "event.end", "event.severity", "host.name", "observer.vendor", "observer.product",
              "observer.version", "tags", "related.ip", "related.hosts", "related.user", "error.message", "event.reason"]
COMMON_SHIRUDO = [
    fld("shirudo.map.name", "keyword", "Name of the upatch map the record came from."),
    fld("shirudo.upatch.name", "keyword", "Name of the upatch that owns the map."),
    fld("shirudo.export_time", "date", "Wall-clock time the target built the OTLP document."),
    fld("shirudo.interval.since", "date", "Start of the export interval the record is a delta of."),
    fld("shirudo.interval.used", "long", "Table entries used in the interval."),
    fld("shirudo.interval.overflow", "long", "Allocations the table refused in the interval; above zero means records were lost."),
    fld("shirudo.interval.lost", "long", "Previous exports left unfinished."),
    fld("shirudo.interval.dropped", "long", "Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst)."),
    fld("shirudo.interval.peek", "boolean", "The snapshot was a non-draining peek."),
]
AGG = [
    fld("shirudo.record.count", "long", "How many times the aggregated event happened in the interval."),
    fld("shirudo.record.first_seen", "date", "First time the aggregated event was seen in the interval."),
    fld("shirudo.record.last_seen", "date", "Last time the aggregated event was seen in the interval."),
    fld("shirudo.executable.dev", "long", "Device number of the executing image's inode."),
    fld("shirudo.executable.ino", "keyword", "Inode number of the executing image."),
    fld("shirudo.cgroup_id", "keyword", "cgroup id of the task."),
]


LEADER = ["pid", "entity_id", "start", "name", "same_as_process"]
PROC_ECS = COMMON_ECS + ["host.id", "user.id", "process.entity_id", "process.pid", "process.name", "process.executable", "process.args",
                         "process.command_line", "process.start", "process.end", "process.exit_code", "process.interactive",
                         "process.tty.char_device.major", "process.tty.char_device.minor", "process.user.id",
                         "process.real_user.id", "process.group.id", "process.parent.pid", "process.parent.entity_id",
                         "process.parent.start", "process.parent.name", "process.entry_leader.interactive",
                         "process.entry_leader.entry_meta.type", "process.session_leader.interactive"] + \
    [f"process.{who}.{f}" for who in ("session_leader", "entry_leader", "group_leader") for f in LEADER]

STREAMS = {
    "health": dict(
        title="Health (keepalive)", desc="Status keepalive: verdict, conditions and the guards' refusal counters.",
        ecs=COMMON_ECS + ["host.boot.id", "host.os.kernel", "service.name", "service.version", "log.level", "event.original"],
        own=[
            fld("shirudo.export_time", "date", "Wall-clock time the target built the keepalive."),
            fld("shirudo.quote", "keyword", "TPM quote of the exact keepalive body (attest=..;sig=..;ak=..).", index=False, doc_values=False),
            fld("shirudo.schema", "keyword", "Keepalive schema, e.g. shirudo.keepalive/1."),
            fld("shirudo.version_id", "keyword", "SHIRUDO_VERSION_ID of the running binary."),
            fld("shirudo.config_root", "keyword", "dm-verity root of the active signed config."),
            fld("shirudo.image.id", "keyword", "IMAGE_ID of os-release."),
            fld("shirudo.image.version", "keyword", "IMAGE_VERSION of os-release."),
            fld("shirudo.image.root", "keyword", "dm-verity root hash of the runtime image."),
            fld("shirudo.health.verdict", "keyword", "ok, degraded, init-pending, reboot-pending, lsm-off or tampered."),
            fld("shirudo.health.cond_raw", "long", "The seven two-bit conditions as sent."),
            fld("shirudo.health.flags_raw", "long", "The flags bit field as sent."),
        ] + [fld(f"shirudo.health.condition.{snake(c)}", "keyword", f"State of {c}: ok, warn, alert or not_evaluated.")
             for c in ("LsmAttached", "KeyringSealed", "ChainIntact", "UpatchesMeasured", "TpmMeasured", "ConfigActive", "XdpCovered")]
          + [fld(f"shirudo.health.flag.{n}", "boolean", f"Keepalive flag {n}.")
             for n in ("register_rebound", "bound_late", "tree_log_mismatch", "tamper_unavailable", "tree_op_pending",
                       "snapshot_unsettled", "integrity_unavailable")]
          + [fld(f"shirudo.tamper.{snake(c)}", "long", f"Refusals counted by the {c} guard this boot (cumulative).") for c in TAMPER]
          + [fld("shirudo.tamper.total", "long", "Sum of every tamper counter (cumulative this boot).")]
          + [fld(f"shirudo.integrity.{snake(c)}", "long", f"Refused changes counted by {c} this boot (cumulative).") for c in INTEGRITY]
          + [fld("shirudo.integrity.total", "long", "Sum of every integrity counter (cumulative this boot).")]
          + [fld(f"shirudo.tree.{k}", t, f"Upatch tree: {k}.") for k, t in
             (("id", "keyword"), ("generation", "long"), ("base_seq", "long"), ("last_seq", "long"),
              ("base_root", "keyword"), ("projection_root", "keyword"), ("mask", "keyword"))]
          + [fld("shirudo.upatches.set_sha256", "keyword", "Digest of the loaded upatch set."),
             fld("shirudo.upatches.count", "long", "Upatches loaded."),
             fld("shirudo.upatches.not_ok", "long", "Loaded upatches the tree holds a status file for.")],
    ),
    "process": dict(
        title="Process lineage (kernel-obs-lineage proc)", desc="One event per exec and exit with parent, session, group and entry leader: feeds Session View.",
        ecs=PROC_ECS,
        own=COMMON_SHIRUDO + [
            fld("shirudo.process.session_unknown", "boolean", "The session leader is no ancestor of the process (it daemonised); the process stands in for it."),
            fld("shirudo.process.group_unknown", "boolean", "The group leader is no ancestor of the process."),
            fld("shirudo.process.args_truncated", "boolean", "The arguments were cut at 127 bytes."),
            fld("shirudo.process.walk_cut", "boolean", "The ancestor walk stopped at its depth limit, so the entry leader may be too low in the tree."),
            fld("shirudo.process.tty", "long", "Controlling terminal as major << 20 | minor; 0 without one."),
            fld("shirudo.executable.dev", "long", "Device number of the executing image's inode."),
            fld("shirudo.executable.ino", "keyword", "Inode number of the executing image."),
            fld("shirudo.cgroup_id", "keyword", "cgroup id of the task."),
        ]),
    "block": dict(
        title="Sandbox refusals (app-sandbox-audit deny)", desc="Operations app-sandbox refused: exec, connect, send, socket, file create/rename/write.",
        ecs=COMMON_ECS + ["process.name", "process.pid", "process.parent.pid", "process.user.id", "file.path", "file.name", "file.directory",
                          "destination.ip", "destination.port", "network.type", "network.direction"],
        own=COMMON_SHIRUDO + AGG + [
            fld("shirudo.deny.operation", "keyword", "exec, connect, sendmsg, socket, create, rename or write."),
            fld("shirudo.deny.target", "keyword", "What was refused: the program, the peer address:port, or the file."),
            fld("shirudo.deny.parent", "keyword", "Name of the directory of a refused file operation."),
            fld("shirudo.deny.sandbox_bits", "long", "Policy bits of the sandboxes the task was in."),
            fld("shirudo.deny.sandbox_names", "keyword", "Names of those sandboxes (apache, php-fpm); other bits as policy-<bit>."),
            fld("shirudo.deny.family", "long", "Socket address family of a refused network operation."),
            fld("shirudo.deny.socket_type", "long", "Socket type of a refused socket creation."),
        ]),
    "exec": dict(
        title="Executed programs (kernel-obs exec)", desc="Programs executed, aggregated per interval by kernel-obs.",
        ecs=COMMON_ECS + ["process.name", "process.executable", "process.pid", "process.user.id", "process.real_user.id",
                          "process.thread.capabilities.effective"],
        own=COMMON_SHIRUDO + AGG + [
            fld("shirudo.exec.interpreter", "boolean", "The record is the interpreter of a script."),
            fld("shirudo.exec.caller_inferred", "boolean", "The task started before the upatch loaded; caller is inferred."),
            fld("shirudo.exec.path_truncated", "boolean", "The resolved path was truncated."),
            fld("shirudo.exec.caller.dev", "long", "Device number of the calling image."),
            fld("shirudo.exec.caller.ino", "keyword", "Inode number of the calling image."),
            fld("shirudo.exec.cap_effective", "keyword", "Effective capability mask in hex."),
        ]),
    "network": dict(
        title="Network activity (kernel-obs net, socket, listen, watch)", desc="Connections, sockets, listeners and watch-list hits.",
        ecs=COMMON_ECS + ["process.pid", "network.transport", "network.direction", "network.type", "network.packets",
                          "network.bytes", "source.ip", "source.port", "source.bytes", "source.packets",
                          "destination.ip", "destination.port", "destination.bytes", "destination.packets"],
        own=COMMON_SHIRUDO + AGG + [
            fld("shirudo.net.role", "keyword", "initiator, acceptor or listener."),
            fld("shirudo.net.family", "keyword", "Address family: inet, inet6 or other."),
            fld("shirudo.net.backlog", "long", "listen() backlog."),
            fld("shirudo.net.listen_kind", "keyword", "listen or bind."),
            fld("shirudo.socket.operation", "keyword", "create, bind, connect, listen, accept, sendmsg, recvmsg, setsockopt, shutdown, socketpair."),
            fld("shirudo.socket.family", "keyword", "Socket family name."),
            fld("shirudo.socket.type", "keyword", "Socket type name."),
            fld("shirudo.socket.protocol", "long", "Socket protocol number."),
            fld("shirudo.socket.bytes_requested", "long", "Bytes requested by send/receive calls (not confirmed transfers)."),
            fld("shirudo.socket.owner.pid", "long", "Pid of the socket's creator."),
            fld("shirudo.socket.actor.pid", "long", "Pid of the caller of the operation."),
            fld("shirudo.watch.matched", "boolean", "The destination is on the upatch's watch list."),
            fld("shirudo.watch.category", "keyword", "What the watched destination is, e.g. cloud-metadata."),
            fld("shirudo.watch.attempts", "long", "Attempts towards the watched destination."),
        ]),
    "dns": dict(
        title="DNS answers (kernel-obs dns)", desc="Names that resolved to an address, per process image.",
        ecs=COMMON_ECS + ["dns.type", "dns.question.name", "dns.question.registered_domain", "dns.question.top_level_domain",
                          "dns.question.subdomain", "dns.resolved_ip", "network.type"],
        own=COMMON_SHIRUDO + AGG + [fld("shirudo.dns.answer_count", "long", "Answers seen for the address in the interval."),
            fld("shirudo.dns.names", "keyword", "Up to four names that resolved to the address (most recent is dns.question.name).")]),
    "privilege": dict(
        title="Privilege transitions (kernel-obs priv)", desc="setuid to root, ptrace, mount, module/kernel loads, userns, bpf(), exec mappings.",
        ecs=COMMON_ECS + ["process.name", "process.pid", "process.user.id", "process.real_user.id"],
        own=COMMON_SHIRUDO + AGG + [
            fld("shirudo.privilege.kind", "keyword", "setuid_root, cred_anomaly, ptrace_attach, mount, kernel_read_file, kernel_load_data, module_request, userns_create, bpf, mmap_exec or mprotect_exec."),
            fld("shirudo.privilege.subtype", "long", "Kind-specific subtype (e.g. requested protection bits)."),
            fld("shirudo.privilege.aux", "keyword", "Kind-specific auxiliary value."),
            fld("shirudo.privilege.detail", "keyword", "Backing file name or other detail."),
        ]),
    "upatch": dict(
        title="Loaded upatches (inventory)", desc="Which upatches a host has loaded, exported by `shirudo-runtime upatch list --json`; the set digest is checkable against the keepalive.",
        ecs=COMMON_ECS + ["file.hash.sha256"],
        own=[
            fld("shirudo.export_time", "date", "Wall-clock time the target ran the inventory (one run = one timestamp)."),
            fld("shirudo.inventory.schema", "long", "Schema of the `upatch list --json` document."),
            fld("shirudo.upatch.name", "keyword", "Name of the upatch."),
            fld("shirudo.upatch.type", "keyword", "load or java."),
            fld("shirudo.upatch.payload_type", "keyword", "bpf or java payload."),
            fld("shirudo.upatch.loaded", "boolean", "The upatch is loaded in the kernel now (archived-only entries are false)."),
            fld("shirudo.upatch.archived", "boolean", "The signed upatch is archived on the host."),
        ]),
    "validation": dict(
        title="CVE validation runs", desc="Results of running a vendor reproducer on a canary host: did the exploit work, was it refused, or is the kernel not affected.",
        ecs=COMMON_ECS + ["host.os.kernel", "vulnerability.id", "vulnerability.reference"],
        own=[
            fld("shirudo.validation.run_id", "keyword", "Identifier of the validation run (all CVEs of one invocation share it)."),
            fld("shirudo.validation.tool", "keyword", "Reproducer or probe that ran."),
            fld("shirudo.validation.result", "keyword", "BROKEN (exploit worked), SAFE (kernel fixed or neutralised), BLOCKED (Shirudo refused it), UNSUPPORTED or ERROR."),
            fld("shirudo.validation.expected", "keyword", "What the run expected, given the shields loaded at the time."),
            fld("shirudo.validation.met_expectation", "boolean", "The result equals the expectation."),
            fld("shirudo.validation.shield_state", "keyword", "none or loaded: whether a blocker for the CVE was loaded during the run."),
            fld("shirudo.validation.shields_loaded", "keyword", "Names of the upatches loaded during the run."),
            fld("shirudo.validation.set_sha256", "keyword", "Digest of the loaded upatch set during the run (matches the keepalive's)."),
            fld("shirudo.validation.canary", "boolean", "The host is on the canary allowlist (reproducers never run elsewhere)."),
            fld("shirudo.validation.duration_ms", "long", "How long the run took."),
            fld("shirudo.validation.restored", "boolean", "Any setting the reproducer changed (sysctl) was put back."),
            fld("shirudo.validation.output", "match_only_text", "Last lines the reproducer printed."),
        ]),
    "exposure": dict(
        title="CVE exposure (host x CVE)", desc="One document per host and CVE per run of exposure.py: advisory data joined with what the host has loaded and what was demonstrated.",
        ecs=COMMON_ECS + ["host.os.kernel", "vulnerability.id", "vulnerability.score.base", "vulnerability.severity",
                          "vulnerability.description", "vulnerability.reference"],
        own=[
            fld("shirudo.exposure.run_id", "keyword", "Identifier of the exposure.py run; one run writes one document per host and CVE."),
            fld("shirudo.exposure.verdict", "keyword", "shield_failing, exposed, shield_untrusted, unknown, monitored_only, impact_reduced, mitigated, mitigated_verified or not_affected. Never 'safe'."),
            fld("shirudo.exposure.rank", "long", "Sort key of the verdict: lower is more urgent."),
            fld("shirudo.exposure.reason", "match_only_text", "One sentence saying why the verdict is what it is."),
            fld("shirudo.exposure.residual_risk", "match_only_text", "What the verdict does not rule out."),
            fld("shirudo.exposure.applicability", "keyword", "affected, not_affected (kernel outside the advisory's ranges) or unknown."),
            fld("shirudo.exposure.applicability_basis", "keyword", "What the applicability rests on."),
            fld("shirudo.exposure.protection", "keyword", "Strongest shield class claimed for the CVE: blocker, sandbox, detector or none."),
            fld("shirudo.exposure.protection_state", "keyword", "loaded, not_loaded, excluded, identity_mismatch, unhealthy or unknown."),
            fld("shirudo.exposure.shields", "keyword", "Shields counted for this host: loaded and applicable."),
            fld("shirudo.exposure.shields_claimed", "keyword", "Every shield the catalogue lists for the CVE."),
            fld("shirudo.exposure.shield_identity", "keyword", "payload_matched (hash pinned in the catalogue) or name_only."),
            fld("shirudo.exposure.evidence", "keyword", "Latest reproducer result for this host and CVE: blocked, safe, broken, unsupported or none."),
            fld("shirudo.exposure.evidence_at", "date", "When that reproducer ran."),
            fld("shirudo.exposure.evidence_shield_state", "keyword", "none or loaded during that run."),
            fld("shirudo.exposure.kev", "boolean", "Listed in the CISA Known Exploited Vulnerabilities catalogue."),
            fld("shirudo.exposure.kev_added", "keyword", "Calendar date (YYYY-MM-DD) CISA added it."),
            fld("shirudo.exposure.kev_due", "keyword", "Calendar date (YYYY-MM-DD) of CISA's remediation due date."),
            fld("shirudo.exposure.kev_ransomware", "keyword", "KEV's known ransomware campaign use."),
            fld("shirudo.exposure.epss", "float", "EPSS exploit probability."),
            fld("shirudo.exposure.epss_percentile", "float", "EPSS percentile."),
            fld("shirudo.exposure.inventory.loaded", "long", "Upatches the inventory lists as loaded."),
            fld("shirudo.exposure.inventory.verified", "boolean", "The inventory's digest equals the keepalive's set_sha256."),
            fld("shirudo.exposure.inventory.age_s", "long", "Seconds since the inventory ran."),
            fld("shirudo.exposure.health.verdict", "keyword", "Shirudo's own verdict from the latest keepalive."),
            fld("shirudo.exposure.health.age_s", "long", "Seconds since that keepalive."),
            fld("shirudo.exposure.trust", "keyword", "self_reported until the TPM quote is verified, then attested."),
            fld("shirudo.exposure.advisory_fetched", "date", "When the NVD, KEV and EPSS data were fetched."),
        ]),
    "file": dict(
        title="Sensitive file access (kernel-obs file)", desc="Opens of credential and persistence files from file-watch.list.",
        ecs=COMMON_ECS + ["file.path", "file.name", "file.directory", "file.extension", "process.pid", "process.user.id"],
        own=COMMON_SHIRUDO + AGG + [
            fld("shirudo.file.mode", "keyword", "r, w or rw."),
            fld("shirudo.file.rule", "long", "Index of the file-watch rule that matched."),
            fld("shirudo.file.fs_magic", "keyword", "Filesystem magic of the opened file's superblock."),
        ]),
}


def yml(items, indent=0):
    """Tiny YAML emitter for a list of flat dicts (keeps this script stdlib-only)."""
    out = []
    for it in items:
        first = True
        for k, v in it.items():
            pre = "- " if first else "  "
            first = False
            if isinstance(v, bool):
                v = "true" if v else "false"
            elif isinstance(v, str):
                v = "'" + v.replace("'", "''") + "'" if (v.startswith("@") or ":" in v or "#" in v or v == "") else v
            out.append(" " * indent + pre + f"{k}: {v}")
    return "\n".join(out) + "\n"


def write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def main():
    base = [fld("data_stream.type", "constant_keyword", "Data stream type."),
            fld("data_stream.dataset", "constant_keyword", "Data stream dataset."),
            fld("data_stream.namespace", "constant_keyword", "Data stream namespace."),
            fld("@timestamp", "date", "Event timestamp."),
            fld("event.module", "constant_keyword", "Event module.", value="shirudo"),
            fld("event.dataset", "constant_keyword", "Event dataset.")]
    write(PKG / "_dev/build/build.yml", f"dependencies:\n  ecs:\n    reference: {ECS_REF}\n    import_mappings: true\n")
    write(PKG / "manifest.yml", f"""format_version: 3.5.0
name: shirudo
title: Shirudo
version: 0.1.0
source:
  license: Apache-2.0
description: ECS-normalised host-security telemetry, Session View and block alerts for Shirudo (BPF-based Linux security platform).
type: integration
categories:
  - security
  - edr_xdr
conditions:
  kibana:
    version: "^9.6.0"
  elastic:
    subscription: basic
    capabilities:
      - security
icons:
  - src: /img/shirudo.svg
    title: Shirudo
    size: 96x96
    type: image/svg+xml
screenshots:
  - src: /img/host-trust.png
    title: Host trust dashboard
    size: 1700x1450
    type: image/png
  - src: /img/activity.png
    title: Activity dashboard
    size: 1700x1450
    type: image/png
  - src: /img/session-view.png
    title: Session View on an alert
    size: 2400x1420
    type: image/png
owner:
  github: ScottElastic
  type: community
""")
    write(PKG / "changelog.yml", f"""- version: 0.1.0
  changes:
    - description: "Initial release: 11 data streams (health, process, block, exec, network, dns, privilege, file, upatch, validation, exposure) with ECS pipelines, 23 detection rules and 3 dashboards."
      type: enhancement
      link: {REPO_URL}/pull/1
""")
    for name, s in STREAMS.items():
        d = PKG / "data_stream" / name
        write(d / "manifest.yml", f"title: {s['title']}\ntype: logs\n")
        write(d / "fields/base-fields.yml", yml(base))
        write(d / "fields/ecs.yml", yml(ext(*sorted(set(s["ecs"])))))
        write(d / "fields/fields.yml", yml(s["own"]))
    print("generated", len(STREAMS), "data streams under", PKG)


if __name__ == "__main__":
    main()
