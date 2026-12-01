# Shirudo

[Shirudo](https://github.com/shirudo-dev/shirudo) is a BPF-based security platform for Linux (announced by [OpenAI](https://openai.com/index/introducing-shirudo/) and
[Cisco](https://isovalent.com/blog/post/cisco-openai-shirudo/)). Targets are agentless: each pushes a TPM-quoted status keepalive and aggregated kernel observations as OpenTelemetry
(OTLP/HTTP) on a timer. This integration maps that data to ECS and adds detections and dashboards for it.

> **Unofficial.** A community project by an individual, not supported by Elastic, the Shirudo project, OpenAI or Cisco. Source, walkthroughs and issues:
> https://github.com/ScottElastic/shirudo-elastic

## What you get

- **11 data streams** (`logs-shirudo.<dataset>-<namespace>`) with ECS mappings and ingest pipelines.
- **23 detection rules**, installed as prebuilt rules: blocks Shirudo made, hunts on kernel observations, process-lineage rules whose alerts open in **Session View**, telemetry health and CVE exposure.
  Each rule has triage notes and a MITRE ATT&CK mapping where one applies.
- **3 dashboards**: *Shirudo — Host trust*, *Shirudo — Activity*, *Shirudo — CVE exposure*.

## Requirements

- Kibana **9.6** with the Security solution.
- An **OpenTelemetry Collector, contrib distribution** (`otelcol-contrib`, 0.166 tested) between your Shirudo targets and Elasticsearch. This is not an Elastic Agent integration with inputs:
  Elastic Agent's built-in collector does not include the `unroll` processor that fans a snapshot out into one document per record. The reference configuration is in the project repository (`collector/`).
- For **Session View** and sandbox-refusal alerts, two forked upatches on the targets (`kernel-obs-lineage`, `app-sandbox-audit`), built and signed with your own keys. Everything else works with Shirudo's stock `kernel-obs`.

## How data gets in

```
Shirudo target ── OTLP/HTTP JSON, TLS 1.3 ──► otelcol-contrib (routes, unrolls, sets data_stream.*) ──► logs-shirudo.<dataset>-<namespace> ──► this package's pipelines (ECS)
```

Keepalives are kept byte-exact in `event.original`, because the TPM quote covers those exact bytes. Counters in the health stream are cumulative per boot, so the block rules compare the last
5 minutes with the 25 before it and never alert on the level.

## Limits, said plainly

- Telemetry is the target's own account: root on the target can stop or forge it. Until TPM quote verification exists, `trust` is `self_reported`.
- One snapshot may not exceed 1 MiB of OTLP; about 640 process records per 5-second snapshot. Past that, records are dropped and counted, and a rule alerts on it.
- Elastic Defend cannot run on a Shirudo-enforcing host (it loads BPF). Elastic Agent without Defend can.
- Verified on Kibana 9.6.0 and one real Shirudo target plus a simulated fleet.

## Data streams

### Health (keepalive) (`health`)

One TPM-quoted status report per host per minute: Shirudo's verdict, its seven conditions, the tamper and integrity counters.

An example event:

An example event for `health` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.565Z",
    "data_stream": {
        "dataset": "shirudo.health",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "keepalive",
        "category": [
            "host"
        ],
        "dataset": "shirudo.health",
        "ingested": "2026-12-01T14:58:10.971856254Z",
        "kind": "event",
        "module": "shirudo",
        "original": "{\"schema\":\"shirudo.keepalive/1\",\"boot_id\":\"82639935-1127-4dab-91b5-f818eabc7f13\",\"version_id\":\"d0d7aa800303439023907d1979d917d46a21bec21f816689c138728a28e84af9\",\"config_root\":\"6d5ed552f448a1c07e3b9d24f5a86c1e0b7d93f2c4e5a6b7180c9d2e3f4a5b6c\",\"kernel_release\":\"7.4.0-rc1-bpf-next+\",\"image_id\":null,\"image_version\":null,\"image_root\":null,\"verdict\":\"ok\",\"cond\":5461,\"flags\":0,\"tamper\":[15,0,0,0,0,1,0,0,0,0,0,8,0,0,0,0,0,1,0,0,1,0,0,0,0,0,7,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0],\"integrity\":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],\"tree_id\":null,\"generation\":null,\"base_seq\":null,\"last_seq\":null,\"base_root\":null,\"projection_root\":null,\"mask\":null,\"set_sha256\":\"5f0c2e8b7a1d4c3f9e6b2a0d8c7f1e3b5a9d4c2e6f8b0a1d3c5e7f9b2d4a6c8e\",\"count\":1,\"not_ok\":0}",
        "provider": "shirudo",
        "severity": 9,
        "type": [
            "info"
        ]
    },
    "host": {
        "boot": {
            "id": "82639935-1127-4dab-91b5-f818eabc7f13"
        },
        "name": "shirudo-vm-1",
        "os": {
            "kernel": "7.4.0-rc1-bpf-next+"
        }
    },
    "log": {
        "level": "info"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "service": {
        "name": "shirudo",
        "version": "58d3fa7"
    },
    "shirudo": {
        "config_root": "6d5ed552f448a1c07e3b9d24f5a86c1e0b7d93f2c4e5a6b7180c9d2e3f4a5b6c",
        "export_time": "2026-12-01T14:58:10.565Z",
        "health": {
            "cond_raw": 5461,
            "condition": {
                "chain_intact": "ok",
                "config_active": "ok",
                "keyring_sealed": "ok",
                "lsm_attached": "ok",
                "tpm_measured": "ok",
                "upatches_measured": "ok",
                "xdp_covered": "ok"
            },
            "flag": {
                "bound_late": false,
                "integrity_unavailable": false,
                "register_rebound": false,
                "snapshot_unsettled": false,
                "tamper_unavailable": false,
                "tree_log_mismatch": false,
                "tree_op_pending": false
            },
            "flags_raw": 0,
            "verdict": "ok"
        },
        "integrity": {
            "acpi_tables": 0,
            "bpf_write_user": 0,
            "dbg_write_kernel": 0,
            "debugfs": 0,
            "dev_mem": 0,
            "device_tree": 0,
            "efi_test": 0,
            "hibernate_location": 0,
            "io_port": 0,
            "kcore": 0,
            "kexec_signature": 0,
            "mmiotrace": 0,
            "module_parameters": 0,
            "module_signature": 0,
            "msr": 0,
            "other": 0,
            "pci_access": 0,
            "pcmcia_cis": 0,
            "rtas_error_injection": 0,
            "tiocsserial": 0,
            "total": 0,
            "xen_user_actions": 0,
            "xmon_write": 0
        },
        "quote": "attest=ZmFrZQ==;sig=ZmFrZQ==;ak=ZmFrZQ==",
        "schema": "shirudo.keepalive/1",
        "tamper": {
            "bpf_command": 8,
            "bpffs_mount": 0,
            "bpffs_umount": 1,
            "bpffs_umount_above": 0,
            "exe_identity": 0,
            "exec_shared": 0,
            "exec_traced": 0,
            "kexec": 0,
            "keyring_write": 0,
            "load_keyring": 0,
            "load_keyring_kind": 0,
            "load_not_loader": 15,
            "load_unsigned": 0,
            "load_unverified": 0,
            "map_create": 1,
            "map_fd_write": 0,
            "map_write": 0,
            "obj_get": 0,
            "obj_pin": 0,
            "perf_attach": 0,
            "pin_entry": 0,
            "pin_rename": 0,
            "pin_unlink": 0,
            "pin_xattr": 0,
            "prog_attach": 0,
            "prog_run": 0,
            "seal_copy_up": 0,
            "seal_core_dump": 0,
            "seal_entry": 2,
            "seal_label": 0,
            "seal_perf": 0,
            "seal_ptrace": 7,
            "seal_rename": 0,
            "seal_rlimit": 0,
            "seal_setattr": 0,
            "seal_signal": 0,
            "seal_unlink": 0,
            "seal_uprobe": 0,
            "seal_write": 1,
            "seal_xattr": 0,
            "total": 35,
            "tpm_extend": 0,
            "tpm_write": 0,
            "xattr_handle": 0
        },
        "upatches": {
            "count": 1,
            "not_ok": 0,
            "set_sha256": "5f0c2e8b7a1d4c3f9e6b2a0d8c7f1e3b5a9d4c2e6f8b0a1d3c5e7f9b2d4a6c8e"
        },
        "version_id": "d0d7aa800303439023907d1979d917d46a21bec21f816689c138728a28e84af9"
    },
    "tags": [
        "preserve_original_event"
    ]
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.original | Raw text message of entire event. Used to demonstrate log integrity or where the full log message (before splitting it up in multiple parts) may be required, e.g. for reindex. This field is not indexed and doc_values are disabled. It cannot be searched, but it can be retrieved from `_source`. If users wish to override this and index this field, please see `Field data types` in the `Elasticsearch Reference`. | keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.boot.id | Linux boot uuid taken from /proc/sys/kernel/random/boot_id. Note the boot_id value from /proc may or may not be the same in containers as on the host. Some container runtimes will bind mount a new boot_id value onto the proc file in each container. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.kernel | Operating system kernel version as a raw string. | keyword |
| log.level | Original log level of the log event. If the source of the event provides a log level or textual severity, this is the one that goes in `log.level`. If your source doesn't specify one, you may put your event transport's severity here (e.g. Syslog severity). Some examples are `warn`, `err`, `i`, `informational`. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| service.name | Name of the service data is collected from. The name of the service is normally user given. This allows for distributed services that run on multiple hosts to correlate the related instances based on the name. In the case of Elasticsearch the `service.name` could contain the cluster name. For Beats the `service.name` is by default a copy of the `service.type` field if no name is specified. | keyword |
| service.version | Version of the service the data was collected from. This allows to look at a data set only for a specific version of a service. | keyword |
| shirudo.config_root | dm-verity root of the active signed config. | keyword |
| shirudo.export_time | Wall-clock time the target built the keepalive. | date |
| shirudo.health.cond_raw | The seven two-bit conditions as sent. | long |
| shirudo.health.condition.chain_intact | State of ChainIntact: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.config_active | State of ConfigActive: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.keyring_sealed | State of KeyringSealed: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.lsm_attached | State of LsmAttached: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.tpm_measured | State of TpmMeasured: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.upatches_measured | State of UpatchesMeasured: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.condition.xdp_covered | State of XdpCovered: ok, warn, alert or not_evaluated. | keyword |
| shirudo.health.flag.bound_late | Keepalive flag bound_late. | boolean |
| shirudo.health.flag.integrity_unavailable | Keepalive flag integrity_unavailable. | boolean |
| shirudo.health.flag.register_rebound | Keepalive flag register_rebound. | boolean |
| shirudo.health.flag.snapshot_unsettled | Keepalive flag snapshot_unsettled. | boolean |
| shirudo.health.flag.tamper_unavailable | Keepalive flag tamper_unavailable. | boolean |
| shirudo.health.flag.tree_log_mismatch | Keepalive flag tree_log_mismatch. | boolean |
| shirudo.health.flag.tree_op_pending | Keepalive flag tree_op_pending. | boolean |
| shirudo.health.flags_raw | The flags bit field as sent. | long |
| shirudo.health.verdict | ok, degraded, init-pending, reboot-pending, lsm-off or tampered. | keyword |
| shirudo.image.id | IMAGE_ID of os-release. | keyword |
| shirudo.image.root | dm-verity root hash of the runtime image. | keyword |
| shirudo.image.version | IMAGE_VERSION of os-release. | keyword |
| shirudo.integrity.acpi_tables | Refused changes counted by AcpiTables this boot (cumulative). | long |
| shirudo.integrity.bpf_write_user | Refused changes counted by BpfWriteUser this boot (cumulative). | long |
| shirudo.integrity.dbg_write_kernel | Refused changes counted by DbgWriteKernel this boot (cumulative). | long |
| shirudo.integrity.debugfs | Refused changes counted by Debugfs this boot (cumulative). | long |
| shirudo.integrity.dev_mem | Refused changes counted by DevMem this boot (cumulative). | long |
| shirudo.integrity.device_tree | Refused changes counted by DeviceTree this boot (cumulative). | long |
| shirudo.integrity.efi_test | Refused changes counted by EfiTest this boot (cumulative). | long |
| shirudo.integrity.hibernate_location | Refused changes counted by HibernateLocation this boot (cumulative). | long |
| shirudo.integrity.io_port | Refused changes counted by IoPort this boot (cumulative). | long |
| shirudo.integrity.kcore | Refused changes counted by Kcore this boot (cumulative). | long |
| shirudo.integrity.kexec_signature | Refused changes counted by KexecSignature this boot (cumulative). | long |
| shirudo.integrity.mmiotrace | Refused changes counted by Mmiotrace this boot (cumulative). | long |
| shirudo.integrity.module_parameters | Refused changes counted by ModuleParameters this boot (cumulative). | long |
| shirudo.integrity.module_signature | Refused changes counted by ModuleSignature this boot (cumulative). | long |
| shirudo.integrity.msr | Refused changes counted by Msr this boot (cumulative). | long |
| shirudo.integrity.other | Refused changes counted by Other this boot (cumulative). | long |
| shirudo.integrity.pci_access | Refused changes counted by PciAccess this boot (cumulative). | long |
| shirudo.integrity.pcmcia_cis | Refused changes counted by PcmciaCis this boot (cumulative). | long |
| shirudo.integrity.rtas_error_injection | Refused changes counted by RtasErrorInjection this boot (cumulative). | long |
| shirudo.integrity.tiocsserial | Refused changes counted by Tiocsserial this boot (cumulative). | long |
| shirudo.integrity.total | Sum of every integrity counter (cumulative this boot). | long |
| shirudo.integrity.xen_user_actions | Refused changes counted by XenUserActions this boot (cumulative). | long |
| shirudo.integrity.xmon_write | Refused changes counted by XmonWrite this boot (cumulative). | long |
| shirudo.quote | TPM quote of the exact keepalive body (attest=..;sig=..;ak=..). | keyword |
| shirudo.schema | Keepalive schema, e.g. shirudo.keepalive/1. | keyword |
| shirudo.tamper.bpf_command | Refusals counted by the BpfCommand guard this boot (cumulative). | long |
| shirudo.tamper.bpffs_mount | Refusals counted by the BpffsMount guard this boot (cumulative). | long |
| shirudo.tamper.bpffs_umount | Refusals counted by the BpffsUmount guard this boot (cumulative). | long |
| shirudo.tamper.bpffs_umount_above | Refusals counted by the BpffsUmountAbove guard this boot (cumulative). | long |
| shirudo.tamper.exe_identity | Refusals counted by the ExeIdentity guard this boot (cumulative). | long |
| shirudo.tamper.exec_shared | Refusals counted by the ExecShared guard this boot (cumulative). | long |
| shirudo.tamper.exec_traced | Refusals counted by the ExecTraced guard this boot (cumulative). | long |
| shirudo.tamper.kexec | Refusals counted by the Kexec guard this boot (cumulative). | long |
| shirudo.tamper.keyring_write | Refusals counted by the KeyringWrite guard this boot (cumulative). | long |
| shirudo.tamper.load_keyring | Refusals counted by the LoadKeyring guard this boot (cumulative). | long |
| shirudo.tamper.load_keyring_kind | Refusals counted by the LoadKeyringKind guard this boot (cumulative). | long |
| shirudo.tamper.load_not_loader | Refusals counted by the LoadNotLoader guard this boot (cumulative). | long |
| shirudo.tamper.load_unsigned | Refusals counted by the LoadUnsigned guard this boot (cumulative). | long |
| shirudo.tamper.load_unverified | Refusals counted by the LoadUnverified guard this boot (cumulative). | long |
| shirudo.tamper.map_create | Refusals counted by the MapCreate guard this boot (cumulative). | long |
| shirudo.tamper.map_fd_write | Refusals counted by the MapFdWrite guard this boot (cumulative). | long |
| shirudo.tamper.map_write | Refusals counted by the MapWrite guard this boot (cumulative). | long |
| shirudo.tamper.obj_get | Refusals counted by the ObjGet guard this boot (cumulative). | long |
| shirudo.tamper.obj_pin | Refusals counted by the ObjPin guard this boot (cumulative). | long |
| shirudo.tamper.perf_attach | Refusals counted by the PerfAttach guard this boot (cumulative). | long |
| shirudo.tamper.pin_entry | Refusals counted by the PinEntry guard this boot (cumulative). | long |
| shirudo.tamper.pin_rename | Refusals counted by the PinRename guard this boot (cumulative). | long |
| shirudo.tamper.pin_unlink | Refusals counted by the PinUnlink guard this boot (cumulative). | long |
| shirudo.tamper.pin_xattr | Refusals counted by the PinXattr guard this boot (cumulative). | long |
| shirudo.tamper.prog_attach | Refusals counted by the ProgAttach guard this boot (cumulative). | long |
| shirudo.tamper.prog_run | Refusals counted by the ProgRun guard this boot (cumulative). | long |
| shirudo.tamper.seal_copy_up | Refusals counted by the SealCopyUp guard this boot (cumulative). | long |
| shirudo.tamper.seal_core_dump | Refusals counted by the SealCoreDump guard this boot (cumulative). | long |
| shirudo.tamper.seal_entry | Refusals counted by the SealEntry guard this boot (cumulative). | long |
| shirudo.tamper.seal_label | Refusals counted by the SealLabel guard this boot (cumulative). | long |
| shirudo.tamper.seal_perf | Refusals counted by the SealPerf guard this boot (cumulative). | long |
| shirudo.tamper.seal_ptrace | Refusals counted by the SealPtrace guard this boot (cumulative). | long |
| shirudo.tamper.seal_rename | Refusals counted by the SealRename guard this boot (cumulative). | long |
| shirudo.tamper.seal_rlimit | Refusals counted by the SealRlimit guard this boot (cumulative). | long |
| shirudo.tamper.seal_setattr | Refusals counted by the SealSetattr guard this boot (cumulative). | long |
| shirudo.tamper.seal_signal | Refusals counted by the SealSignal guard this boot (cumulative). | long |
| shirudo.tamper.seal_unlink | Refusals counted by the SealUnlink guard this boot (cumulative). | long |
| shirudo.tamper.seal_uprobe | Refusals counted by the SealUprobe guard this boot (cumulative). | long |
| shirudo.tamper.seal_write | Refusals counted by the SealWrite guard this boot (cumulative). | long |
| shirudo.tamper.seal_xattr | Refusals counted by the SealXattr guard this boot (cumulative). | long |
| shirudo.tamper.total | Sum of every tamper counter (cumulative this boot). | long |
| shirudo.tamper.tpm_extend | Refusals counted by the TpmExtend guard this boot (cumulative). | long |
| shirudo.tamper.tpm_write | Refusals counted by the TpmWrite guard this boot (cumulative). | long |
| shirudo.tamper.xattr_handle | Refusals counted by the XattrHandle guard this boot (cumulative). | long |
| shirudo.tree.base_root | Upatch tree: base_root. | keyword |
| shirudo.tree.base_seq | Upatch tree: base_seq. | long |
| shirudo.tree.generation | Upatch tree: generation. | long |
| shirudo.tree.id | Upatch tree: id. | keyword |
| shirudo.tree.last_seq | Upatch tree: last_seq. | long |
| shirudo.tree.mask | Upatch tree: mask. | keyword |
| shirudo.tree.projection_root | Upatch tree: projection_root. | keyword |
| shirudo.upatches.count | Upatches loaded. | long |
| shirudo.upatches.not_ok | Loaded upatches the tree holds a status file for. | long |
| shirudo.upatches.set_sha256 | Digest of the loaded upatch set. | keyword |
| shirudo.version_id | SHIRUDO_VERSION_ID of the running binary. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Process lineage (`process`)

One exec or exit of a process, with its parent, session leader and entry leader. This is what Kibana's Session View reads. Needs the `kernel-obs-lineage` upatch.

An example event:

An example event for `process` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:53:20.565Z",
    "data_stream": {
        "dataset": "shirudo.process",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "exec",
        "category": [
            "process"
        ],
        "dataset": "shirudo.process",
        "ingested": "2026-12-01T14:58:11.870840476Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs-lineage",
        "type": [
            "start"
        ]
    },
    "host": {
        "id": "shirudo-vm-1",
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "args": [
            "-bash"
        ],
        "command_line": "-bash",
        "entity_id": "shirudo-vm-1-1201-1796136800565341952",
        "entry_leader": {
            "entity_id": "shirudo-vm-1-900-1796136790565341952",
            "entry_meta": {
                "type": "sshd"
            },
            "interactive": false,
            "name": "sshd",
            "pid": 900,
            "same_as_process": false,
            "start": "2026-12-01T14:53:10.565Z"
        },
        "executable": "/usr/bin/bash",
        "group": {
            "id": "1000"
        },
        "group_leader": {
            "entity_id": "shirudo-vm-1-1201-1796136800565341952",
            "name": "bash",
            "pid": 1201,
            "same_as_process": true,
            "start": "2026-12-01T14:53:20.565Z"
        },
        "interactive": true,
        "name": "bash",
        "parent": {
            "entity_id": "shirudo-vm-1-900-1796136790565341952",
            "name": "sshd",
            "pid": 900,
            "start": "2026-12-01T14:53:10.565Z"
        },
        "pid": 1201,
        "real_user": {
            "id": "1000"
        },
        "session_leader": {
            "entity_id": "shirudo-vm-1-1201-1796136800565341952",
            "interactive": true,
            "name": "bash",
            "pid": 1201,
            "same_as_process": true,
            "start": "2026-12-01T14:53:20.565Z"
        },
        "start": "2026-12-01T14:53:20.565Z",
        "tty": {
            "char_device": {
                "major": 136,
                "minor": 0
            }
        },
        "user": {
            "id": "1000"
        }
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "executable": {
            "dev": 259,
            "ino": "132201"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "proc"
        },
        "process": {
            "args_truncated": false,
            "group_unknown": false,
            "session_unknown": false,
            "tty": 142606336,
            "walk_cut": false
        },
        "upatch": {
            "name": "kernel-obs-lineage"
        }
    },
    "user": {
        "id": "1000"
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.id | Unique host id. As hostname is not always unique, use values that are meaningful in your environment. Example: The current usage of `beat.name`. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.args | Array of process arguments, starting with the absolute path to the executable. May be filtered to protect sensitive information. | keyword |
| process.command_line | Full command line that started the process, including the absolute path to the executable, and all arguments. Some arguments may be filtered to protect sensitive information. | wildcard |
| process.command_line.text | Multi-field of `process.command_line`. | match_only_text |
| process.end | The time the process ended. | date |
| process.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.entry_leader.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.entry_leader.entry_meta.type | The entry type for the entry session leader. Values include: init(e.g systemd), sshd, ssm, kubelet, teleport, terminal, console Note: This field is only set on process.session_leader. | keyword |
| process.entry_leader.interactive | Whether the process is connected to an interactive shell. Process interactivity is inferred from the processes file descriptors. If the character device for the controlling tty is the same as stdin and stderr for the process, the process is considered interactive. Note: A non-interactive process can belong to an interactive session and is simply one that does not have open file descriptors reading the controlling TTY on FD 0 (stdin) or writing to the controlling TTY on FD 2 (stderr). A backgrounded process is still considered interactive if stdin and stderr are connected to the controlling TTY. | boolean |
| process.entry_leader.name | Process name. Sometimes called program name or similar. | keyword |
| process.entry_leader.name.text | Multi-field of `process.entry_leader.name`. | match_only_text |
| process.entry_leader.pid | Process id. | long |
| process.entry_leader.same_as_process | This boolean is used to identify if a leader process is the same as the top level process. For example, if `process.group_leader.same_as_process = true`, it means the process event in question is the leader of its process group. Details under `process.\*` like `pid` would be the same under `process.group_leader.\*` The same applies for both `process.session_leader` and `process.entry_leader`. This field exists to the benefit of EQL and other rule engines since it's not possible to compare equality between two fields in a single document. e.g `process.entity_id` = `process.group_leader.entity_id` (top level process is the process group leader) OR `process.entity_id` = `process.entry_leader.entity_id` (top level process is the entry session leader) Instead these rules could be written like: `process.group_leader.same_as_process: true` OR `process.entry_leader.same_as_process: true` Note: This field is only set on `process.entry_leader`, `process.session_leader` and `process.group_leader`. | boolean |
| process.entry_leader.start | The time the process started. | date |
| process.executable | Absolute path to the process executable. | keyword |
| process.executable.text | Multi-field of `process.executable`. | match_only_text |
| process.exit_code | The exit code of the process, if this is a termination event. The field should be absent if there is no exit code for the event (e.g. process start). | long |
| process.group.id | Unique identifier for the group on the system/platform. | keyword |
| process.group_leader.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.group_leader.name | Process name. Sometimes called program name or similar. | keyword |
| process.group_leader.name.text | Multi-field of `process.group_leader.name`. | match_only_text |
| process.group_leader.pid | Process id. | long |
| process.group_leader.same_as_process | This boolean is used to identify if a leader process is the same as the top level process. For example, if `process.group_leader.same_as_process = true`, it means the process event in question is the leader of its process group. Details under `process.\*` like `pid` would be the same under `process.group_leader.\*` The same applies for both `process.session_leader` and `process.entry_leader`. This field exists to the benefit of EQL and other rule engines since it's not possible to compare equality between two fields in a single document. e.g `process.entity_id` = `process.group_leader.entity_id` (top level process is the process group leader) OR `process.entity_id` = `process.entry_leader.entity_id` (top level process is the entry session leader) Instead these rules could be written like: `process.group_leader.same_as_process: true` OR `process.entry_leader.same_as_process: true` Note: This field is only set on `process.entry_leader`, `process.session_leader` and `process.group_leader`. | boolean |
| process.group_leader.start | The time the process started. | date |
| process.interactive | Whether the process is connected to an interactive shell. Process interactivity is inferred from the processes file descriptors. If the character device for the controlling tty is the same as stdin and stderr for the process, the process is considered interactive. Note: A non-interactive process can belong to an interactive session and is simply one that does not have open file descriptors reading the controlling TTY on FD 0 (stdin) or writing to the controlling TTY on FD 2 (stderr). A backgrounded process is still considered interactive if stdin and stderr are connected to the controlling TTY. | boolean |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.parent.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.parent.name | Process name. Sometimes called program name or similar. | keyword |
| process.parent.name.text | Multi-field of `process.parent.name`. | match_only_text |
| process.parent.pid | Process id. | long |
| process.parent.start | The time the process started. | date |
| process.pid | Process id. | long |
| process.real_user.id | Unique identifier of the user. | keyword |
| process.session_leader.entity_id | Unique identifier for the process. The implementation of this is specified by the data source, but some examples of what could be used here are a process-generated UUID, Sysmon Process GUIDs, or a hash of some uniquely identifying components of a process. Constructing a globally unique identifier is a common practice to mitigate PID reuse as well as to identify a specific process over time, across multiple monitored hosts. | keyword |
| process.session_leader.interactive | Whether the process is connected to an interactive shell. Process interactivity is inferred from the processes file descriptors. If the character device for the controlling tty is the same as stdin and stderr for the process, the process is considered interactive. Note: A non-interactive process can belong to an interactive session and is simply one that does not have open file descriptors reading the controlling TTY on FD 0 (stdin) or writing to the controlling TTY on FD 2 (stderr). A backgrounded process is still considered interactive if stdin and stderr are connected to the controlling TTY. | boolean |
| process.session_leader.name | Process name. Sometimes called program name or similar. | keyword |
| process.session_leader.name.text | Multi-field of `process.session_leader.name`. | match_only_text |
| process.session_leader.pid | Process id. | long |
| process.session_leader.same_as_process | This boolean is used to identify if a leader process is the same as the top level process. For example, if `process.group_leader.same_as_process = true`, it means the process event in question is the leader of its process group. Details under `process.\*` like `pid` would be the same under `process.group_leader.\*` The same applies for both `process.session_leader` and `process.entry_leader`. This field exists to the benefit of EQL and other rule engines since it's not possible to compare equality between two fields in a single document. e.g `process.entity_id` = `process.group_leader.entity_id` (top level process is the process group leader) OR `process.entity_id` = `process.entry_leader.entity_id` (top level process is the entry session leader) Instead these rules could be written like: `process.group_leader.same_as_process: true` OR `process.entry_leader.same_as_process: true` Note: This field is only set on `process.entry_leader`, `process.session_leader` and `process.group_leader`. | boolean |
| process.session_leader.start | The time the process started. | date |
| process.start | The time the process started. | date |
| process.tty.char_device.major | The major number identifies the driver associated with the device. The character device's major and minor numbers can be algorithmically combined to produce the more familiar terminal identifiers such as "ttyS0" and "pts/0". For more details, please refer to the Linux kernel documentation. | long |
| process.tty.char_device.minor | The minor number is used only by the driver specified by the major number; other parts of the kernel don’t use it, and merely pass it along to the driver. It is common for a driver to control several devices; the minor number provides a way for the driver to differentiate among them. | long |
| process.user.id | Unique identifier of the user. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.process.args_truncated | The arguments were cut at 127 bytes. | boolean |
| shirudo.process.group_unknown | The group leader is no ancestor of the process. | boolean |
| shirudo.process.session_unknown | The session leader is no ancestor of the process (it daemonised); the process stands in for it. | boolean |
| shirudo.process.tty | Controlling terminal as major \<\< 20 | minor; 0 without one. | long |
| shirudo.process.walk_cut | The ancestor walk stopped at its depth limit, so the entry leader may be too low in the tree. | boolean |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |
| user.id | Unique identifier of the user. | keyword |


### Sandbox refusals (`block`)

One operation a sandboxed application was refused. Needs the `app-sandbox-audit` upatch.

An example event:

An example event for `block` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.165Z",
    "data_stream": {
        "dataset": "shirudo.block",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "exec_denied",
        "category": [
            "process"
        ],
        "dataset": "shirudo.block",
        "end": "2026-12-01T14:58:10.165Z",
        "ingested": "2026-12-01T14:58:12.170642236Z",
        "kind": "event",
        "module": "shirudo",
        "outcome": "failure",
        "provider": "app-sandbox-audit",
        "reason": "app-sandbox policy",
        "start": "2026-12-01T14:58:07.565Z",
        "type": [
            "denied"
        ]
    },
    "file": {
        "directory": "/usr/bin",
        "name": "id",
        "path": "/usr/bin/id"
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "name": "runner",
        "parent": {
            "pid": 13300
        },
        "pid": 13318,
        "user": {
            "id": "0"
        }
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "deny": {
            "operation": "exec",
            "sandbox_bits": 4,
            "sandbox_names": [
                "policy-4"
            ],
            "target": "/usr/bin/id"
        },
        "executable": {
            "dev": 259,
            "ino": "131500"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "deny"
        },
        "record": {
            "count": 1,
            "first_seen": "2026-12-01T14:58:07.565Z",
            "last_seen": "2026-12-01T14:58:10.165Z"
        },
        "upatch": {
            "name": "app-sandbox-audit"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| destination.ip | IP address of the destination (IPv4 or IPv6). | ip |
| destination.port | Port of the destination. | long |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| file.directory | Directory where the file is located. It should include the drive letter, when appropriate. | keyword |
| file.name | Name of the file including the extension, without the directory. | keyword |
| file.path | Full path to the file, including the file name. It should include the drive letter, when appropriate. | keyword |
| file.path.text | Multi-field of `file.path`. | match_only_text |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| network.direction | Direction of the network traffic. When mapping events from a host-based monitoring context, populate this field from the host's point of view, using the values "ingress" or "egress". When mapping events from a network or perimeter-based monitoring context, populate this field from the point of view of the network perimeter, using the values "inbound", "outbound", "internal" or "external". Note that "internal" is not crossing perimeter boundaries, and is meant to describe communication between two hosts within the perimeter. Note also that "external" is meant to describe traffic between two hosts that are external to the perimeter. This could for example be useful for ISPs or VPN service providers. | keyword |
| network.type | In the OSI Model this would be the Network Layer. ipv4, ipv6, ipsec, pim, etc The field value must be normalized to lowercase for querying. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.parent.pid | Process id. | long |
| process.pid | Process id. | long |
| process.user.id | Unique identifier of the user. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.deny.family | Socket address family of a refused network operation. | long |
| shirudo.deny.operation | exec, connect, sendmsg, socket, create, rename or write. | keyword |
| shirudo.deny.parent | Name of the directory of a refused file operation. | keyword |
| shirudo.deny.sandbox_bits | Policy bits of the sandboxes the task was in. | long |
| shirudo.deny.sandbox_names | Names of those sandboxes (apache, php-fpm); other bits as policy-\<bit\>. | keyword |
| shirudo.deny.socket_type | Socket type of a refused socket creation. | long |
| shirudo.deny.target | What was refused: the program, the peer address:port, or the file. | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Executed programs (`exec`)

Executable identity and exec edges from `kernel-obs`.

An example event:

An example event for `exec` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.065Z",
    "data_stream": {
        "dataset": "shirudo.exec",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "exec",
        "category": [
            "process"
        ],
        "dataset": "shirudo.exec",
        "end": "2026-12-01T14:58:10.065Z",
        "ingested": "2026-12-01T14:58:11.275464710Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs",
        "start": "2026-12-01T14:58:06.565Z",
        "type": [
            "start"
        ]
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "executable": "/usr/bin/curl",
        "name": "curl",
        "pid": 4242,
        "real_user": {
            "id": "0"
        },
        "thread": {
            "capabilities": {
                "effective": [
                    "CAP_CHOWN",
                    "CAP_DAC_OVERRIDE",
                    "CAP_DAC_READ_SEARCH",
                    "CAP_FOWNER",
                    "CAP_FSETID",
                    "CAP_KILL",
                    "CAP_SETGID",
                    "CAP_SETUID",
                    "CAP_SETPCAP",
                    "CAP_LINUX_IMMUTABLE",
                    "CAP_NET_BIND_SERVICE",
                    "CAP_NET_BROADCAST",
                    "CAP_NET_ADMIN",
                    "CAP_NET_RAW",
                    "CAP_IPC_LOCK",
                    "CAP_IPC_OWNER",
                    "CAP_SYS_MODULE",
                    "CAP_SYS_RAWIO",
                    "CAP_SYS_CHROOT",
                    "CAP_SYS_PTRACE",
                    "CAP_SYS_PACCT",
                    "CAP_SYS_ADMIN",
                    "CAP_SYS_BOOT",
                    "CAP_SYS_NICE",
                    "CAP_SYS_RESOURCE",
                    "CAP_SYS_TIME",
                    "CAP_SYS_TTY_CONFIG",
                    "CAP_MKNOD",
                    "CAP_LEASE",
                    "CAP_AUDIT_WRITE",
                    "CAP_AUDIT_CONTROL",
                    "CAP_SETFCAP",
                    "CAP_MAC_OVERRIDE",
                    "CAP_MAC_ADMIN",
                    "CAP_SYSLOG",
                    "CAP_WAKE_ALARM",
                    "CAP_BLOCK_SUSPEND",
                    "CAP_AUDIT_READ"
                ]
            }
        },
        "user": {
            "id": "0"
        }
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "exec": {
            "caller": {
                "dev": 259,
                "ino": "131099"
            },
            "caller_inferred": false,
            "cap_effective": "3fffffffff",
            "interpreter": false,
            "path_truncated": false
        },
        "executable": {
            "dev": 259,
            "ino": "131077"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "exec"
        },
        "record": {
            "count": 1,
            "first_seen": "2026-12-01T14:58:06.565Z",
            "last_seen": "2026-12-01T14:58:10.065Z"
        },
        "upatch": {
            "name": "kernel-obs"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.executable | Absolute path to the process executable. | keyword |
| process.executable.text | Multi-field of `process.executable`. | match_only_text |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.pid | Process id. | long |
| process.real_user.id | Unique identifier of the user. | keyword |
| process.thread.capabilities.effective | This is the set of capabilities used by the kernel to perform permission checks for the thread. | keyword |
| process.user.id | Unique identifier of the user. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.exec.caller.dev | Device number of the calling image. | long |
| shirudo.exec.caller.ino | Inode number of the calling image. | keyword |
| shirudo.exec.caller_inferred | The task started before the upatch loaded; caller is inferred. | boolean |
| shirudo.exec.cap_effective | Effective capability mask in hex. | keyword |
| shirudo.exec.interpreter | The record is the interpreter of a script. | boolean |
| shirudo.exec.path_truncated | The resolved path was truncated. | boolean |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Network activity (`network`)

Flows, sockets, listeners and watch-list contacts from `kernel-obs`.

An example event:

An example event for `network` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.065Z",
    "data_stream": {
        "dataset": "shirudo.network",
        "namespace": "default",
        "type": "logs"
    },
    "destination": {
        "bytes": 8192,
        "ip": "93.184.216.34",
        "packets": 20,
        "port": 443
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "network_flow",
        "category": [
            "network"
        ],
        "dataset": "shirudo.network",
        "end": "2026-12-01T14:58:10.065Z",
        "ingested": "2026-12-01T14:58:11.572847124Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs",
        "start": "2026-12-01T14:58:06.565Z",
        "type": [
            "connection",
            "start"
        ]
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "network": {
        "bytes": 10240,
        "direction": "egress",
        "packets": 32,
        "transport": "tcp",
        "type": "ipv4"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "pid": 4242
    },
    "related": {
        "ip": [
            "93.184.216.34"
        ]
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "executable": {
            "dev": 259,
            "ino": "131077"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "net"
        },
        "net": {
            "family": "inet",
            "role": "initiator"
        },
        "record": {
            "count": 3,
            "first_seen": "2026-12-01T14:58:06.565Z",
            "last_seen": "2026-12-01T14:58:10.065Z"
        },
        "upatch": {
            "name": "kernel-obs"
        }
    },
    "source": {
        "bytes": 2048,
        "packets": 12
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| destination.bytes | Bytes sent from the destination to the source. | long |
| destination.ip | IP address of the destination (IPv4 or IPv6). | ip |
| destination.packets | Packets sent from the destination to the source. | long |
| destination.port | Port of the destination. | long |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| network.bytes | Total bytes transferred in both directions. If `source.bytes` and `destination.bytes` are known, `network.bytes` is their sum. | long |
| network.direction | Direction of the network traffic. When mapping events from a host-based monitoring context, populate this field from the host's point of view, using the values "ingress" or "egress". When mapping events from a network or perimeter-based monitoring context, populate this field from the point of view of the network perimeter, using the values "inbound", "outbound", "internal" or "external". Note that "internal" is not crossing perimeter boundaries, and is meant to describe communication between two hosts within the perimeter. Note also that "external" is meant to describe traffic between two hosts that are external to the perimeter. This could for example be useful for ISPs or VPN service providers. | keyword |
| network.packets | Total packets transferred in both directions. If `source.packets` and `destination.packets` are known, `network.packets` is their sum. | long |
| network.transport | Same as network.iana_number, but instead using the Keyword name of the transport layer (udp, tcp, ipv6-icmp, etc.) The field value must be normalized to lowercase for querying. | keyword |
| network.type | In the OSI Model this would be the Network Layer. ipv4, ipv6, ipsec, pim, etc The field value must be normalized to lowercase for querying. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.pid | Process id. | long |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.net.backlog | listen() backlog. | long |
| shirudo.net.family | Address family: inet, inet6 or other. | keyword |
| shirudo.net.listen_kind | listen or bind. | keyword |
| shirudo.net.role | initiator, acceptor or listener. | keyword |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.socket.actor.pid | Pid of the caller of the operation. | long |
| shirudo.socket.bytes_requested | Bytes requested by send/receive calls (not confirmed transfers). | long |
| shirudo.socket.family | Socket family name. | keyword |
| shirudo.socket.operation | create, bind, connect, listen, accept, sendmsg, recvmsg, setsockopt, shutdown, socketpair. | keyword |
| shirudo.socket.owner.pid | Pid of the socket's creator. | long |
| shirudo.socket.protocol | Socket protocol number. | long |
| shirudo.socket.type | Socket type name. | keyword |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| shirudo.watch.attempts | Attempts towards the watched destination. | long |
| shirudo.watch.category | What the watched destination is, e.g. cloud-metadata. | keyword |
| shirudo.watch.matched | The destination is on the upatch's watch list. | boolean |
| source.bytes | Bytes sent from the source to the destination. | long |
| source.ip | IP address of the source (IPv4 or IPv6). | ip |
| source.packets | Packets sent from the source to the destination. | long |
| source.port | Port of the source. | long |
| tags | List of keywords used to tag each event. | keyword |


### DNS answers (`dns`)

Answered addresses mapped to names.

An example event:

An example event for `dns` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.065Z",
    "data_stream": {
        "dataset": "shirudo.dns",
        "namespace": "default",
        "type": "logs"
    },
    "dns": {
        "question": {
            "domain": "evil.example.net",
            "name": "evil.example.net",
            "registered_domain": "example.net",
            "subdomain": "evil",
            "top_level_domain": "net"
        },
        "resolved_ip": [
            "203.0.113.50"
        ],
        "type": "answer"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "dns_answer",
        "category": [
            "network"
        ],
        "dataset": "shirudo.dns",
        "end": "2026-12-01T14:58:10.065Z",
        "ingested": "2026-12-01T14:58:12.471136264Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs",
        "start": "2026-12-01T14:58:06.565Z",
        "type": [
            "protocol",
            "info"
        ]
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "network": {
        "type": "ipv4"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "related": {
        "ip": [
            "203.0.113.50"
        ]
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "dns": {
            "answer_count": 3,
            "names": [
                "evil.example.net",
                "cdn.evil.example.net"
            ]
        },
        "executable": {
            "dev": 259,
            "ino": "131077"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "dns"
        },
        "record": {
            "count": 3,
            "first_seen": "2026-12-01T14:58:06.565Z",
            "last_seen": "2026-12-01T14:58:10.065Z"
        },
        "upatch": {
            "name": "kernel-obs"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| dns.question.name | The name being queried. If the name field contains non-printable characters (below 32 or above 126), those characters should be represented as escaped base 10 integers (\DDD). Back slashes and quotes should be escaped. Tabs, carriage returns, and line feeds should be converted to \t, \r, and \n respectively. | keyword |
| dns.question.registered_domain | The highest registered domain, stripped of the subdomain. For example, the registered domain for "foo.example.com" is "example.com". This value can be determined precisely with a list like the public suffix list (https://publicsuffix.org). Trying to approximate this by simply taking the last two labels will not work well for TLDs such as "co.uk". | keyword |
| dns.question.subdomain | The subdomain is all of the labels under the registered_domain. If the domain has multiple levels of subdomain, such as "sub2.sub1.example.com", the subdomain field should contain "sub2.sub1", with no trailing period. | keyword |
| dns.question.top_level_domain | The effective top level domain (eTLD), also known as the domain suffix, is the last part of the domain name. For example, the top level domain for example.com is "com". This value can be determined precisely with a list like the public suffix list (https://publicsuffix.org). Trying to approximate this by simply taking the last label will not work well for effective TLDs such as "co.uk". | keyword |
| dns.resolved_ip | Array containing all IPs seen in `answers.data`. The `answers` array can be difficult to use, because of the variety of data formats it can contain. Extracting all IP addresses seen in there to `dns.resolved_ip` makes it possible to index them as IP addresses, and makes them easier to visualize and query for. | ip |
| dns.type | The type of DNS event captured, query or answer. If your source of DNS events only gives you DNS queries, you should only create dns events of type `dns.type:query`. If your source of DNS events gives you answers as well, you should create one event per query (optionally as soon as the query is seen). And a second event containing all query details as well as an array of answers. | keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| network.type | In the OSI Model this would be the Network Layer. ipv4, ipv6, ipsec, pim, etc The field value must be normalized to lowercase for querying. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.dns.answer_count | Answers seen for the address in the interval. | long |
| shirudo.dns.names | Up to four names that resolved to the address (most recent is dns.question.name). | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Privilege transitions (`privilege`)

setuid, credential anomalies, ptrace, kernel module and kernel data loads.

An example event:

An example event for `privilege` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.365Z",
    "data_stream": {
        "dataset": "shirudo.privilege",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "setuid_root",
        "category": [
            "process",
            "iam"
        ],
        "dataset": "shirudo.privilege",
        "end": "2026-12-01T14:58:10.365Z",
        "ingested": "2026-12-01T14:58:13.054417518Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs",
        "start": "2026-12-01T14:58:07.565Z",
        "type": [
            "change"
        ]
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "name": "su",
        "pid": 1500,
        "real_user": {
            "id": "1000"
        },
        "user": {
            "id": "0"
        }
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "executable": {
            "dev": 259,
            "ino": "131120"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "priv"
        },
        "privilege": {
            "aux": "0",
            "kind": "setuid_root",
            "subtype": 0
        },
        "record": {
            "count": 1,
            "first_seen": "2026-12-01T14:58:07.565Z",
            "last_seen": "2026-12-01T14:58:10.365Z"
        },
        "upatch": {
            "name": "kernel-obs"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.name | Process name. Sometimes called program name or similar. | keyword |
| process.name.text | Multi-field of `process.name`. | match_only_text |
| process.pid | Process id. | long |
| process.real_user.id | Unique identifier of the user. | keyword |
| process.user.id | Unique identifier of the user. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.privilege.aux | Kind-specific auxiliary value. | keyword |
| shirudo.privilege.detail | Backing file name or other detail. | keyword |
| shirudo.privilege.kind | setuid_root, cred_anomaly, ptrace_attach, mount, kernel_read_file, kernel_load_data, module_request, userns_create, bpf, mmap_exec or mprotect_exec. | keyword |
| shirudo.privilege.subtype | Kind-specific subtype (e.g. requested protection bits). | long |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Sensitive file access (`file`)

Opens of credential and persistence files.

An example event:

An example event for `file` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.065Z",
    "data_stream": {
        "dataset": "shirudo.file",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "open",
        "category": [
            "file"
        ],
        "dataset": "shirudo.file",
        "end": "2026-12-01T14:58:10.065Z",
        "ingested": "2026-12-01T14:58:13.335684360Z",
        "kind": "event",
        "module": "shirudo",
        "provider": "kernel-obs",
        "start": "2026-12-01T14:58:06.565Z",
        "type": [
            "access"
        ]
    },
    "file": {
        "directory": "/etc",
        "name": "shadow",
        "path": "/etc/shadow"
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "process": {
        "pid": 4242,
        "user": {
            "id": "0"
        }
    },
    "service": {},
    "shirudo": {
        "cgroup_id": "8123",
        "executable": {
            "dev": 259,
            "ino": "131077"
        },
        "export_time": "2026-12-01T14:58:10.565Z",
        "file": {
            "fs_magic": "61267",
            "mode": "r",
            "rule": 1
        },
        "interval": {
            "lost": 0,
            "overflow": 0,
            "peek": false,
            "since": "2026-12-01T14:58:05.565Z",
            "used": 0
        },
        "map": {
            "name": "file"
        },
        "record": {
            "count": 2,
            "first_seen": "2026-12-01T14:58:06.565Z",
            "last_seen": "2026-12-01T14:58:10.065Z"
        },
        "upatch": {
            "name": "kernel-obs"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| file.directory | Directory where the file is located. It should include the drive letter, when appropriate. | keyword |
| file.extension | File extension, excluding the leading dot. Note that when the file name has multiple extensions (example.tar.gz), only the last one should be captured ("gz", not "tar.gz"). | keyword |
| file.name | Name of the file including the extension, without the directory. | keyword |
| file.path | Full path to the file, including the file name. It should include the drive letter, when appropriate. | keyword |
| file.path.text | Multi-field of `file.path`. | match_only_text |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| process.pid | Process id. | long |
| process.user.id | Unique identifier of the user. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.cgroup_id | cgroup id of the task. | keyword |
| shirudo.executable.dev | Device number of the executing image's inode. | long |
| shirudo.executable.ino | Inode number of the executing image. | keyword |
| shirudo.export_time | Wall-clock time the target built the OTLP document. | date |
| shirudo.file.fs_magic | Filesystem magic of the opened file's superblock. | keyword |
| shirudo.file.mode | r, w or rw. | keyword |
| shirudo.file.rule | Index of the file-watch rule that matched. | long |
| shirudo.interval.dropped | Records the decoder left out to keep the snapshot under map_export.log_record_max_bytes (a burst). | long |
| shirudo.interval.lost | Previous exports left unfinished. | long |
| shirudo.interval.overflow | Allocations the table refused in the interval; above zero means records were lost. | long |
| shirudo.interval.peek | The snapshot was a non-draining peek. | boolean |
| shirudo.interval.since | Start of the export interval the record is a delta of. | date |
| shirudo.interval.used | Table entries used in the interval. | long |
| shirudo.map.name | Name of the upatch map the record came from. | keyword |
| shirudo.record.count | How many times the aggregated event happened in the interval. | long |
| shirudo.record.first_seen | First time the aggregated event was seen in the interval. | date |
| shirudo.record.last_seen | Last time the aggregated event was seen in the interval. | date |
| shirudo.upatch.name | Name of the upatch that owns the map. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### Loaded upatches (`upatch`)

The upatches loaded on a host (inventory export).

An example event:

An example event for `upatch` looks as following:

```json
{
    "@timestamp": "2026-12-01T14:58:10.565Z",
    "data_stream": {
        "dataset": "shirudo.upatch",
        "namespace": "default",
        "type": "logs"
    },
    "ecs": {
        "version": "9.5.0"
    },
    "event": {
        "action": "upatch_inventory",
        "category": [
            "configuration"
        ],
        "dataset": "shirudo.upatch",
        "ingested": "2026-12-01T14:58:12.758536262Z",
        "kind": "state",
        "module": "shirudo",
        "provider": "shirudo",
        "type": [
            "info"
        ]
    },
    "file": {
        "hash": {
            "sha256": "e4ce20c38a06c84ba85bae711aad4cf7b1e8eed03b464b9be76cbc629738575b"
        }
    },
    "host": {
        "name": "shirudo-vm-1"
    },
    "observer": {
        "product": "shirudo",
        "vendor": "shirudo-dev",
        "version": "58d3fa7"
    },
    "service": {},
    "shirudo": {
        "export_time": "2026-12-01T14:58:10.565Z",
        "inventory": {
            "schema": 1
        },
        "upatch": {
            "archived": true,
            "loaded": true,
            "name": "app-sandbox-audit",
            "payload_type": "bpf",
            "type": "load"
        }
    }
}
```

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| file.hash.sha256 | SHA256 hash. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.export_time | Wall-clock time the target ran the inventory (one run = one timestamp). | date |
| shirudo.inventory.schema | Schema of the `upatch list --json` document. | long |
| shirudo.upatch.archived | The signed upatch is archived on the host. | boolean |
| shirudo.upatch.loaded | The upatch is loaded in the kernel now (archived-only entries are false). | boolean |
| shirudo.upatch.name | Name of the upatch. | keyword |
| shirudo.upatch.payload_type | bpf or java payload. | keyword |
| shirudo.upatch.type | load or java. | keyword |
| tags | List of keywords used to tag each event. | keyword |


### CVE validation runs (`validation`)

One reproducer run on a canary host. Written by the project's scripts, not the collector.

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.kernel | Operating system kernel version as a raw string. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.validation.canary | The host is on the canary allowlist (reproducers never run elsewhere). | boolean |
| shirudo.validation.duration_ms | How long the run took. | long |
| shirudo.validation.expected | What the run expected, given the shields loaded at the time. | keyword |
| shirudo.validation.met_expectation | The result equals the expectation. | boolean |
| shirudo.validation.output | Last lines the reproducer printed. | match_only_text |
| shirudo.validation.restored | Any setting the reproducer changed (sysctl) was put back. | boolean |
| shirudo.validation.result | BROKEN (exploit worked), SAFE (kernel fixed or neutralised), BLOCKED (Shirudo refused it), UNSUPPORTED or ERROR. | keyword |
| shirudo.validation.run_id | Identifier of the validation run (all CVEs of one invocation share it). | keyword |
| shirudo.validation.set_sha256 | Digest of the loaded upatch set during the run (matches the keepalive's). | keyword |
| shirudo.validation.shield_state | none or loaded: whether a blocker for the CVE was loaded during the run. | keyword |
| shirudo.validation.shields_loaded | Names of the upatches loaded during the run. | keyword |
| shirudo.validation.tool | Reproducer or probe that ran. | keyword |
| tags | List of keywords used to tag each event. | keyword |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |
| vulnerability.reference | A resource that provides additional information, context, and mitigations for the identified vulnerability. | keyword |


### CVE exposure (`exposure`)

One verdict per host and CVE. Written by the project's exposure job.

**Fields**

**Exported fields**

| Field | Description | Type |
|---|---|---|
| @timestamp | Event timestamp. | date |
| data_stream.dataset | Data stream dataset. | constant_keyword |
| data_stream.namespace | Data stream namespace. | constant_keyword |
| data_stream.type | Data stream type. | constant_keyword |
| error.message | Error message. | match_only_text |
| event.action | The action captured by the event. This describes the information in the event. It is more specific than `event.category`. Examples are `group-add`, `process-started`, `file-created`. The value is normally defined by the implementer. | keyword |
| event.category | This is one of four ECS Categorization Fields, and indicates the second level in the ECS category hierarchy. `event.category` represents the "big buckets" of ECS categories. For example, filtering on `event.category:process` yields all events relating to process activity. This field is closely related to `event.type`, which is used as a subcategory. This field is an array. This will allow proper categorization of some events that fall in multiple categories. | keyword |
| event.dataset | Event dataset. | constant_keyword |
| event.end | `event.end` contains the date when the event ended or when the activity was last observed. | date |
| event.kind | This is one of four ECS Categorization Fields, and indicates the highest level in the ECS category hierarchy. `event.kind` gives high-level information about what type of information the event contains, without being specific to the contents of the event. For example, values of this field distinguish alert events from metric events. The value of this field can be used to inform how these kinds of events should be handled. They may warrant different retention, different access control, it may also help understand whether the data is coming in at a regular interval or not. | keyword |
| event.module | Event module. | constant_keyword |
| event.outcome | This is one of four ECS Categorization Fields, and indicates the lowest level in the ECS category hierarchy. `event.outcome` simply denotes whether the event represents a success or a failure from the perspective of the entity that produced the event. Note that when a single transaction is described in multiple events, each event may populate different values of `event.outcome`, according to their perspective. Also note that in the case of a compound event (a single event that contains multiple logical events), this field should be populated with the value that best captures the overall success or failure from the perspective of the event producer. Further note that not all events will have an associated outcome. For example, this field is generally not populated for metric events, events with `event.type:info`, or any events for which an outcome does not make logical sense. | keyword |
| event.provider | Source of the event. Event transports such as Syslog or the Windows Event Log typically mention the source of an event. It can be the name of the software that generated the event (e.g. Sysmon, httpd), or of a subsystem of the operating system (kernel, Microsoft-Windows-Security-Auditing). | keyword |
| event.reason | Reason why this event happened, according to the source. This describes the why of a particular action or outcome captured in the event. Where `event.action` captures the action from the event, `event.reason` describes why that action was taken. For example, a web proxy with an `event.action` which denied the request may also populate `event.reason` with the reason why (e.g. `blocked site`). | keyword |
| event.severity | The numeric severity of the event according to your event source. What the different severity values mean can be different between sources and use cases. It's up to the implementer to make sure severities are consistent across events from the same source. The Syslog severity belongs in `log.syslog.severity.code`. `event.severity` is meant to represent the severity according to the event source (e.g. firewall, IDS). If the event source does not publish its own severity, you may optionally copy the `log.syslog.severity.code` to `event.severity`. | long |
| event.start | `event.start` contains the date when the event started or when the activity was first observed. | date |
| event.type | This is one of four ECS Categorization Fields, and indicates the third level in the ECS category hierarchy. `event.type` represents a categorization "sub-bucket" that, when used along with the `event.category` field values, enables filtering events down to a level appropriate for single visualization. This field is an array. This will allow proper categorization of some events that fall in multiple event types. | keyword |
| host.name | Name of the host. It can contain what hostname returns on Unix systems, the fully qualified domain name (FQDN), or a name specified by the user. The recommended value is the lowercase FQDN of the host. | keyword |
| host.os.kernel | Operating system kernel version as a raw string. | keyword |
| observer.product | The product name of the observer. | keyword |
| observer.vendor | Vendor name of the observer. | keyword |
| observer.version | Observer version. | keyword |
| related.hosts | All hostnames or other host identifiers seen on your event. Example identifiers include FQDNs, domain names, workstation names, or aliases. | keyword |
| related.ip | All of the IPs seen on your event. | ip |
| related.user | All the user names or other user identifiers seen on the event. | keyword |
| shirudo.exposure.advisory_fetched | When the NVD, KEV and EPSS data were fetched. | date |
| shirudo.exposure.applicability | affected, not_affected (kernel outside the advisory's ranges) or unknown. | keyword |
| shirudo.exposure.applicability_basis | What the applicability rests on. | keyword |
| shirudo.exposure.epss | EPSS exploit probability. | float |
| shirudo.exposure.epss_percentile | EPSS percentile. | float |
| shirudo.exposure.evidence | Latest reproducer result for this host and CVE: blocked, safe, broken, unsupported or none. | keyword |
| shirudo.exposure.evidence_at | When that reproducer ran. | date |
| shirudo.exposure.evidence_shield_state | none or loaded during that run. | keyword |
| shirudo.exposure.health.age_s | Seconds since that keepalive. | long |
| shirudo.exposure.health.verdict | Shirudo's own verdict from the latest keepalive. | keyword |
| shirudo.exposure.inventory.age_s | Seconds since the inventory ran. | long |
| shirudo.exposure.inventory.loaded | Upatches the inventory lists as loaded. | long |
| shirudo.exposure.inventory.verified | The inventory's digest equals the keepalive's set_sha256. | boolean |
| shirudo.exposure.kev | Listed in the CISA Known Exploited Vulnerabilities catalogue. | boolean |
| shirudo.exposure.kev_added | Calendar date (YYYY-MM-DD) CISA added it. | keyword |
| shirudo.exposure.kev_due | Calendar date (YYYY-MM-DD) of CISA's remediation due date. | keyword |
| shirudo.exposure.kev_ransomware | KEV's known ransomware campaign use. | keyword |
| shirudo.exposure.protection | Strongest shield class claimed for the CVE: blocker, sandbox, detector or none. | keyword |
| shirudo.exposure.protection_state | loaded, not_loaded, excluded, identity_mismatch, unhealthy or unknown. | keyword |
| shirudo.exposure.rank | Sort key of the verdict: lower is more urgent. | long |
| shirudo.exposure.reason | One sentence saying why the verdict is what it is. | match_only_text |
| shirudo.exposure.residual_risk | What the verdict does not rule out. | match_only_text |
| shirudo.exposure.run_id | Identifier of the exposure.py run; one run writes one document per host and CVE. | keyword |
| shirudo.exposure.shield_identity | payload_matched (hash pinned in the catalogue) or name_only. | keyword |
| shirudo.exposure.shields | Shields counted for this host: loaded and applicable. | keyword |
| shirudo.exposure.shields_claimed | Every shield the catalogue lists for the CVE. | keyword |
| shirudo.exposure.trust | self_reported until the TPM quote is verified, then attested. | keyword |
| shirudo.exposure.verdict | shield_failing, exposed, shield_untrusted, unknown, monitored_only, impact_reduced, mitigated, mitigated_verified or not_affected. Never 'safe'. | keyword |
| tags | List of keywords used to tag each event. | keyword |
| vulnerability.description | The description of the vulnerability that provides additional context of the vulnerability. For example (https://cve.mitre.org/about/faqs.html#cve_entry_descriptions_created) | keyword |
| vulnerability.description.text | Multi-field of `vulnerability.description`. | match_only_text |
| vulnerability.id | The identification (ID) is the number portion of a vulnerability entry. It includes a unique identification number for the vulnerability. For example (https://cve.mitre.org/about/faqs.html#what_is_cve_id) | keyword |
| vulnerability.reference | A resource that provides additional information, context, and mitigations for the identified vulnerability. | keyword |
| vulnerability.score.base | Scores can range from 0.0 to 10.0, with 10.0 being the most severe. Base scores cover an assessment for exploitability metrics (attack vector, complexity, privileges, and user interaction), impact metrics (confidentiality, integrity, and availability), and scope. For example (https://www.first.org/cvss/specification-document) | float |
| vulnerability.severity | The severity of the vulnerability can help with metrics and internal prioritization regarding remediation. For example (https://nvd.nist.gov/vuln-metrics/cvss) | keyword |


## More

Install, connect a target, the rule reference with triage guidance, the CVE exposure model and troubleshooting: https://github.com/ScottElastic/shirudo-elastic/tree/main/docs
