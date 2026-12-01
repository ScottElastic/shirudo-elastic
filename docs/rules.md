# Detection rules

23 rules, generated from `rules/*.json` by `scripts/gen_docs_rules.py`; do not edit by hand. Every rule carries the tag `Shirudo` and, where the technique is clear, a MITRE ATT&CK mapping. Each has triage notes; most list known false positives.

The Fleet package installs them as prebuilt rules with ids `shirudo-*` (immutable, upgradable). The importable file `shirudo-rules.ndjson` carries the same rules as editable custom rules with ids `shi-*`, disabled. Use one or the other, not both; see [install.md](install.md).

Counters in the *Blocks* group are cumulative per boot, and a healthy host already shows some at boot, so those rules compare the last 5 minutes with the 25 before it, per `host.boot.id`, and never alert on the level.

| Rule | Severity | Runs | Data source |
|---|---|---|---|
| **Blocks: what Shirudo refused** | | | |
| [Guard blocked a tamper attempt](#shi-guard-refusals-rose) | high | 1m | ES&#124;QL, logs-shirudo.health-* |
| [Shirudo refused BPF program loads](#shi-bpf-loads-refused) | medium | 1m | ES&#124;QL, logs-shirudo.health-* |
| [Sandbox blocked an operation](#shi-sandbox-denied) | high | 1m | query, logs-shirudo.block-* |
| [Blocked a change to the running kernel](#shi-integrity-refusals-rose) | critical | 1m | ES&#124;QL, logs-shirudo.health-* |
| [Host verdict is tampered or LSM is off](#shi-verdict-tampered) | critical | 1m | query, logs-shirudo.health-* |
| [Host verdict is degraded or pending](#shi-verdict-degraded) | low | 1m | query, logs-shirudo.health-* |
| [Host stopped sending Shirudo keepalives](#shi-keepalive-silent) | medium | 5m | ES&#124;QL, logs-shirudo.health-* |
| **Hunts: what kernel-obs observed** | | | |
| [Process contacted the cloud metadata service](#shi-imds-access) | medium | 1m | query, logs-shirudo.network-* |
| [Process holds root with nothing to explain it](#shi-cred-anomaly) | high | 1m | query, logs-shirudo.privilege-* |
| [Process attached to another with ptrace](#shi-ptrace-attach) | medium | 1m | query, logs-shirudo.privilege-* |
| [Kernel module or kernel data loaded](#shi-kernel-load) | medium | 1m | query, logs-shirudo.privilege-* |
| [Credential or persistence file opened for writing](#shi-sensitive-file-write) | high | 1m | query, logs-shirudo.file-* |
| [Packet or XDP socket created](#shi-raw-socket) | medium | 1m | query, logs-shirudo.network-* |
| **Sessions: process lineage** | | | |
| [Command line targets the cloud metadata service](#shi-proc-imds-cmdline) | high | 1m | query, logs-shirudo.process-* |
| [Program executed from a world-writable directory](#shi-proc-exec-from-tmp) | medium | 1m | query, logs-shirudo.process-* |
| [Shell with a network redirect on its command line](#shi-proc-reverse-shell) | high | 1m | query, logs-shirudo.process-* |
| **Telemetry health** | | | |
| [Telemetry table overflowed](#shi-table-overflow) | medium | 1m | query, logs-shirudo.* |
| **CVE exposure** | | | |
| [Exploit got through a loaded blocker](#shi-cve-shield-failing) | critical | 5m | query, logs-shirudo.exposure-* |
| [Known-exploited CVE with no working shield](#shi-cve-kev-exposed) | high | 5m | query, logs-shirudo.exposure-* |
| [Host's shield inventory does not match its keepalive](#shi-cve-inventory-mismatch) | medium | 5m | ES&#124;QL, logs-shirudo.exposure-* |
| [Reproducer did not confirm the blocker](#shi-cve-validation-unexpected) | medium | 5m | query, logs-shirudo.validation-* |
| [CVE exposure job stopped](#shi-cve-exposure-stale) | medium | 5m | ES&#124;QL, logs-shirudo.exposure-* |
| [CVE advisory data is stale](#shi-cve-advisory-stale) | low | 30m | ES&#124;QL, logs-shirudo.exposure-* |

## Blocks: what Shirudo refused

Shirudo's guards and lockdown said no; these rules make the refusal visible.

### <a id="shi-guard-refusals-rose"></a>Guard blocked a tamper attempt

`shi-guard-refusals-rose` · **high** (risk 73) · every 1m, looks back 35m · ES|QL, logs-shirudo.health-*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

A counter of Shirudo's tamper guards rose on a host whose telemetry was already flowing: something on the host tried an operation the guards refused (loading unsigned BPF, writing a protected map, touching the sealed keyring, unmounting the private bpffs, tampering with pins or the TPM register). `refused_by` names each counter and how many refusals it added. Refused loads of ordinary BPF programs are the next rule's business: unsigned BPF agents trip those routinely. The counters are cumulative per boot, so the rule compares the last 5 minutes with the 25 minutes before it, per boot.

**Triage**
- `refused_by` lists the guards and the number of refusals added in the window.
- Open the host's health keepalives and its `shirudo.upatch` activity around `last_seen`.
- A rise of `LoadNotLoader` right after boot is a BPF agent or systemd unit trying to load unsigned programs; confirm what it was before closing.
- Telemetry is the target's own account: confirm with `shirudo attest` before treating the host as clean.

**Known false positives**

- An administrator working on the sealed state through shirudo itself (key or tree operations) can touch these guards.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.health-*
| WHERE @timestamp >= NOW() - 30 minutes AND shirudo.tamper.total IS NOT NULL
| STATS older = MAX(shirudo.tamper.total) WHERE @timestamp < NOW() - 5 minutes,
        last_seen = MAX(@timestamp),
        o_load_unsigned = MAX(shirudo.tamper.load_unsigned) WHERE @timestamp < NOW() - 5 minutes,
        n_load_unsigned = MAX(shirudo.tamper.load_unsigned) WHERE @timestamp >= NOW() - 5 minutes,
        o_load_unverified = MAX(shirudo.tamper.load_unverified) WHERE @timestamp < NOW() - 5 minutes,
        n_load_unverified = MAX(shirudo.tamper.load_unverified) WHERE @timestamp >= NOW() - 5 minutes,
        o_load_keyring_kind = MAX(shirudo.tamper.load_keyring_kind) WHERE @timestamp < NOW() - 5 minutes,
        n_load_keyring_kind = MAX(shirudo.tamper.load_keyring_kind) WHERE @timestamp >= NOW() - 5 minutes,
        o_load_keyring = MAX(shirudo.tamper.load_keyring) WHERE @timestamp < NOW() - 5 minutes,
        n_load_keyring = MAX(shirudo.tamper.load_keyring) WHERE @timestamp >= NOW() - 5 minutes,
        o_map_write = MAX(shirudo.tamper.map_write) WHERE @timestamp < NOW() - 5 minutes,
        n_map_write = MAX(shirudo.tamper.map_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_map_fd_write = MAX(shirudo.tamper.map_fd_write) WHERE @timestamp < NOW() - 5 minutes,
        n_map_fd_write = MAX(shirudo.tamper.map_fd_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_prog_run = MAX(shirudo.tamper.prog_run) WHERE @timestamp < NOW() - 5 minutes,
        n_prog_run = MAX(shirudo.tamper.prog_run) WHERE @timestamp >= NOW() - 5 minutes,
        o_prog_attach = MAX(shirudo.tamper.prog_attach) WHERE @timestamp < NOW() - 5 minutes,
        n_prog_attach = MAX(shirudo.tamper.prog_attach) WHERE @timestamp >= NOW() - 5 minutes,
        o_obj_pin = MAX(shirudo.tamper.obj_pin) WHERE @timestamp < NOW() - 5 minutes,
        n_obj_pin = MAX(shirudo.tamper.obj_pin) WHERE @timestamp >= NOW() - 5 minutes,
        o_exe_identity = MAX(shirudo.tamper.exe_identity) WHERE @timestamp < NOW() - 5 minutes,
        n_exe_identity = MAX(shirudo.tamper.exe_identity) WHERE @timestamp >= NOW() - 5 minutes,
        o_keyring_write = MAX(shirudo.tamper.keyring_write) WHERE @timestamp < NOW() - 5 minutes,
        n_keyring_write = MAX(shirudo.tamper.keyring_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_pin_unlink = MAX(shirudo.tamper.pin_unlink) WHERE @timestamp < NOW() - 5 minutes,
        n_pin_unlink = MAX(shirudo.tamper.pin_unlink) WHERE @timestamp >= NOW() - 5 minutes,
        o_pin_rename = MAX(shirudo.tamper.pin_rename) WHERE @timestamp < NOW() - 5 minutes,
        n_pin_rename = MAX(shirudo.tamper.pin_rename) WHERE @timestamp >= NOW() - 5 minutes,
        o_pin_xattr = MAX(shirudo.tamper.pin_xattr) WHERE @timestamp < NOW() - 5 minutes,
        n_pin_xattr = MAX(shirudo.tamper.pin_xattr) WHERE @timestamp >= NOW() - 5 minutes,
        o_bpffs_umount = MAX(shirudo.tamper.bpffs_umount) WHERE @timestamp < NOW() - 5 minutes,
        n_bpffs_umount = MAX(shirudo.tamper.bpffs_umount) WHERE @timestamp >= NOW() - 5 minutes,
        o_bpffs_umount_above = MAX(shirudo.tamper.bpffs_umount_above) WHERE @timestamp < NOW() - 5 minutes,
        n_bpffs_umount_above = MAX(shirudo.tamper.bpffs_umount_above) WHERE @timestamp >= NOW() - 5 minutes,
        o_bpffs_mount = MAX(shirudo.tamper.bpffs_mount) WHERE @timestamp < NOW() - 5 minutes,
        n_bpffs_mount = MAX(shirudo.tamper.bpffs_mount) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_write = MAX(shirudo.tamper.seal_write) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_write = MAX(shirudo.tamper.seal_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_unlink = MAX(shirudo.tamper.seal_unlink) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_unlink = MAX(shirudo.tamper.seal_unlink) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_rename = MAX(shirudo.tamper.seal_rename) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_rename = MAX(shirudo.tamper.seal_rename) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_setattr = MAX(shirudo.tamper.seal_setattr) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_setattr = MAX(shirudo.tamper.seal_setattr) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_xattr = MAX(shirudo.tamper.seal_xattr) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_xattr = MAX(shirudo.tamper.seal_xattr) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_label = MAX(shirudo.tamper.seal_label) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_label = MAX(shirudo.tamper.seal_label) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_ptrace = MAX(shirudo.tamper.seal_ptrace) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_ptrace = MAX(shirudo.tamper.seal_ptrace) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_perf = MAX(shirudo.tamper.seal_perf) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_perf = MAX(shirudo.tamper.seal_perf) WHERE @timestamp >= NOW() - 5 minutes,
        o_exec_traced = MAX(shirudo.tamper.exec_traced) WHERE @timestamp < NOW() - 5 minutes,
        n_exec_traced = MAX(shirudo.tamper.exec_traced) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_entry = MAX(shirudo.tamper.seal_entry) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_entry = MAX(shirudo.tamper.seal_entry) WHERE @timestamp >= NOW() - 5 minutes,
        o_perf_attach = MAX(shirudo.tamper.perf_attach) WHERE @timestamp < NOW() - 5 minutes,
        n_perf_attach = MAX(shirudo.tamper.perf_attach) WHERE @timestamp >= NOW() - 5 minutes,
        o_pin_entry = MAX(shirudo.tamper.pin_entry) WHERE @timestamp < NOW() - 5 minutes,
        n_pin_entry = MAX(shirudo.tamper.pin_entry) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_copy_up = MAX(shirudo.tamper.seal_copy_up) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_copy_up = MAX(shirudo.tamper.seal_copy_up) WHERE @timestamp >= NOW() - 5 minutes,
        o_kexec = MAX(shirudo.tamper.kexec) WHERE @timestamp < NOW() - 5 minutes,
        n_kexec = MAX(shirudo.tamper.kexec) WHERE @timestamp >= NOW() - 5 minutes,
        o_tpm_extend = MAX(shirudo.tamper.tpm_extend) WHERE @timestamp < NOW() - 5 minutes,
        n_tpm_extend = MAX(shirudo.tamper.tpm_extend) WHERE @timestamp >= NOW() - 5 minutes,
        o_tpm_write = MAX(shirudo.tamper.tpm_write) WHERE @timestamp < NOW() - 5 minutes,
        n_tpm_write = MAX(shirudo.tamper.tpm_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_signal = MAX(shirudo.tamper.seal_signal) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_signal = MAX(shirudo.tamper.seal_signal) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_core_dump = MAX(shirudo.tamper.seal_core_dump) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_core_dump = MAX(shirudo.tamper.seal_core_dump) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_uprobe = MAX(shirudo.tamper.seal_uprobe) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_uprobe = MAX(shirudo.tamper.seal_uprobe) WHERE @timestamp >= NOW() - 5 minutes,
        o_xattr_handle = MAX(shirudo.tamper.xattr_handle) WHERE @timestamp < NOW() - 5 minutes,
        n_xattr_handle = MAX(shirudo.tamper.xattr_handle) WHERE @timestamp >= NOW() - 5 minutes,
        o_exec_shared = MAX(shirudo.tamper.exec_shared) WHERE @timestamp < NOW() - 5 minutes,
        n_exec_shared = MAX(shirudo.tamper.exec_shared) WHERE @timestamp >= NOW() - 5 minutes,
        o_seal_rlimit = MAX(shirudo.tamper.seal_rlimit) WHERE @timestamp < NOW() - 5 minutes,
        n_seal_rlimit = MAX(shirudo.tamper.seal_rlimit) WHERE @timestamp >= NOW() - 5 minutes
  BY host.name, host.boot.id
| WHERE older IS NOT NULL
| EVAL refusals_added = COALESCE(n_load_unsigned, o_load_unsigned, 0) - COALESCE(o_load_unsigned, 0) + COALESCE(n_load_unverified, o_load_unverified, 0) - COALESCE(o_load_unverified, 0) + COALESCE(n_load_keyring_kind, o_load_keyring_kind, 0) - COALESCE(o_load_keyring_kind, 0) + COALESCE(n_load_keyring, o_load_keyring, 0) - COALESCE(o_load_keyring, 0) + COALESCE(n_map_write, o_map_write, 0) - COALESCE(o_map_write, 0) + COALESCE(n_map_fd_write, o_map_fd_write, 0) - COALESCE(o_map_fd_write, 0) + COALESCE(n_prog_run, o_prog_run, 0) - COALESCE(o_prog_run, 0) + COALESCE(n_prog_attach, o_prog_attach, 0) - COALESCE(o_prog_attach, 0) + COALESCE(n_obj_pin, o_obj_pin, 0) - COALESCE(o_obj_pin, 0) + COALESCE(n_exe_identity, o_exe_identity, 0) - COALESCE(o_exe_identity, 0) + COALESCE(n_keyring_write, o_keyring_write, 0) - COALESCE(o_keyring_write, 0) + COALESCE(n_pin_unlink, o_pin_unlink, 0) - COALESCE(o_pin_unlink, 0) + COALESCE(n_pin_rename, o_pin_rename, 0) - COALESCE(o_pin_rename, 0) + COALESCE(n_pin_xattr, o_pin_xattr, 0) - COALESCE(o_pin_xattr, 0) + COALESCE(n_bpffs_umount, o_bpffs_umount, 0) - COALESCE(o_bpffs_umount, 0) + COALESCE(n_bpffs_umount_above, o_bpffs_umount_above, 0) - COALESCE(o_bpffs_umount_above, 0) + COALESCE(n_bpffs_mount, o_bpffs_mount, 0) - COALESCE(o_bpffs_mount, 0) + COALESCE(n_seal_write, o_seal_write, 0) - COALESCE(o_seal_write, 0) + COALESCE(n_seal_unlink, o_seal_unlink, 0) - COALESCE(o_seal_unlink, 0) + COALESCE(n_seal_rename, o_seal_rename, 0) - COALESCE(o_seal_rename, 0) + COALESCE(n_seal_setattr, o_seal_setattr, 0) - COALESCE(o_seal_setattr, 0) + COALESCE(n_seal_xattr, o_seal_xattr, 0) - COALESCE(o_seal_xattr, 0) + COALESCE(n_seal_label, o_seal_label, 0) - COALESCE(o_seal_label, 0) + COALESCE(n_seal_ptrace, o_seal_ptrace, 0) - COALESCE(o_seal_ptrace, 0) + COALESCE(n_seal_perf, o_seal_perf, 0) - COALESCE(o_seal_perf, 0) + COALESCE(n_exec_traced, o_exec_traced, 0) - COALESCE(o_exec_traced, 0) + COALESCE(n_seal_entry, o_seal_entry, 0) - COALESCE(o_seal_entry, 0) + COALESCE(n_perf_attach, o_perf_attach, 0) - COALESCE(o_perf_attach, 0) + COALESCE(n_pin_entry, o_pin_entry, 0) - COALESCE(o_pin_entry, 0) + COALESCE(n_seal_copy_up, o_seal_copy_up, 0) - COALESCE(o_seal_copy_up, 0) + COALESCE(n_kexec, o_kexec, 0) - COALESCE(o_kexec, 0) + COALESCE(n_tpm_extend, o_tpm_extend, 0) - COALESCE(o_tpm_extend, 0) + COALESCE(n_tpm_write, o_tpm_write, 0) - COALESCE(o_tpm_write, 0) + COALESCE(n_seal_signal, o_seal_signal, 0) - COALESCE(o_seal_signal, 0) + COALESCE(n_seal_core_dump, o_seal_core_dump, 0) - COALESCE(o_seal_core_dump, 0) + COALESCE(n_seal_uprobe, o_seal_uprobe, 0) - COALESCE(o_seal_uprobe, 0) + COALESCE(n_xattr_handle, o_xattr_handle, 0) - COALESCE(o_xattr_handle, 0) + COALESCE(n_exec_shared, o_exec_shared, 0) - COALESCE(o_exec_shared, 0) + COALESCE(n_seal_rlimit, o_seal_rlimit, 0) - COALESCE(o_seal_rlimit, 0)
| WHERE refusals_added > 0
| EVAL refused_by = TRIM(CONCAT(CONCAT(CASE(n_load_unsigned > o_load_unsigned, CONCAT("LoadUnsigned+", TO_STRING(n_load_unsigned - o_load_unsigned), " "), ""), CASE(n_load_unverified > o_load_unverified, CONCAT("LoadUnverified+", TO_STRING(n_load_unverified - o_load_unverified), " "), ""), CASE(n_load_keyring_kind > o_load_keyring_kind, CONCAT("LoadKeyringKind+", TO_STRING(n_load_keyring_kind - o_load_keyring_kind), " "), ""), CASE(n_load_keyring > o_load_keyring, CONCAT("LoadKeyring+", TO_STRING(n_load_keyring - o_load_keyring), " "), ""), CASE(n_map_write > o_map_write, CONCAT("MapWrite+", TO_STRING(n_map_write - o_map_write), " "), ""), CASE(n_map_fd_write > o_map_fd_write, CONCAT("MapFdWrite+", TO_STRING(n_map_fd_write - o_map_fd_write), " "), ""), CASE(n_prog_run > o_prog_run, CONCAT("ProgRun+", TO_STRING(n_prog_run - o_prog_run), " "), ""), CASE(n_prog_attach > o_prog_attach, CONCAT("ProgAttach+", TO_STRING(n_prog_attach - o_prog_attach), " "), ""), CASE(n_obj_pin > o_obj_pin, CONCAT("ObjPin+", TO_STRING(n_obj_pin - o_obj_pin), " "), ""), CASE(n_exe_identity > o_exe_identity, CONCAT("ExeIdentity+", TO_STRING(n_exe_identity - o_exe_identity), " "), ""), CASE(n_keyring_write > o_keyring_write, CONCAT("KeyringWrite+", TO_STRING(n_keyring_write - o_keyring_write), " "), ""), CASE(n_pin_unlink > o_pin_unlink, CONCAT("PinUnlink+", TO_STRING(n_pin_unlink - o_pin_unlink), " "), ""), CASE(n_pin_rename > o_pin_rename, CONCAT("PinRename+", TO_STRING(n_pin_rename - o_pin_rename), " "), ""), CASE(n_pin_xattr > o_pin_xattr, CONCAT("PinXattr+", TO_STRING(n_pin_xattr - o_pin_xattr), " "), ""), CASE(n_bpffs_umount > o_bpffs_umount, CONCAT("BpffsUmount+", TO_STRING(n_bpffs_umount - o_bpffs_umount), " "), ""), CASE(n_bpffs_umount_above > o_bpffs_umount_above, CONCAT("BpffsUmountAbove+", TO_STRING(n_bpffs_umount_above - o_bpffs_umount_above), " "), "")), CONCAT(CASE(n_bpffs_mount > o_bpffs_mount, CONCAT("BpffsMount+", TO_STRING(n_bpffs_mount - o_bpffs_mount), " "), ""), CASE(n_seal_write > o_seal_write, CONCAT("SealWrite+", TO_STRING(n_seal_write - o_seal_write), " "), ""), CASE(n_seal_unlink > o_seal_unlink, CONCAT("SealUnlink+", TO_STRING(n_seal_unlink - o_seal_unlink), " "), ""), CASE(n_seal_rename > o_seal_rename, CONCAT("SealRename+", TO_STRING(n_seal_rename - o_seal_rename), " "), ""), CASE(n_seal_setattr > o_seal_setattr, CONCAT("SealSetattr+", TO_STRING(n_seal_setattr - o_seal_setattr), " "), ""), CASE(n_seal_xattr > o_seal_xattr, CONCAT("SealXattr+", TO_STRING(n_seal_xattr - o_seal_xattr), " "), ""), CASE(n_seal_label > o_seal_label, CONCAT("SealLabel+", TO_STRING(n_seal_label - o_seal_label), " "), ""), CASE(n_seal_ptrace > o_seal_ptrace, CONCAT("SealPtrace+", TO_STRING(n_seal_ptrace - o_seal_ptrace), " "), ""), CASE(n_seal_perf > o_seal_perf, CONCAT("SealPerf+", TO_STRING(n_seal_perf - o_seal_perf), " "), ""), CASE(n_exec_traced > o_exec_traced, CONCAT("ExecTraced+", TO_STRING(n_exec_traced - o_exec_traced), " "), ""), CASE(n_seal_entry > o_seal_entry, CONCAT("SealEntry+", TO_STRING(n_seal_entry - o_seal_entry), " "), ""), CASE(n_perf_attach > o_perf_attach, CONCAT("PerfAttach+", TO_STRING(n_perf_attach - o_perf_attach), " "), ""), CASE(n_pin_entry > o_pin_entry, CONCAT("PinEntry+", TO_STRING(n_pin_entry - o_pin_entry), " "), ""), CASE(n_seal_copy_up > o_seal_copy_up, CONCAT("SealCopyUp+", TO_STRING(n_seal_copy_up - o_seal_copy_up), " "), ""), CASE(n_kexec > o_kexec, CONCAT("Kexec+", TO_STRING(n_kexec - o_kexec), " "), ""), CASE(n_tpm_extend > o_tpm_extend, CONCAT("TpmExtend+", TO_STRING(n_tpm_extend - o_tpm_extend), " "), "")), CONCAT(CASE(n_tpm_write > o_tpm_write, CONCAT("TpmWrite+", TO_STRING(n_tpm_write - o_tpm_write), " "), ""), CASE(n_seal_signal > o_seal_signal, CONCAT("SealSignal+", TO_STRING(n_seal_signal - o_seal_signal), " "), ""), CASE(n_seal_core_dump > o_seal_core_dump, CONCAT("SealCoreDump+", TO_STRING(n_seal_core_dump - o_seal_core_dump), " "), ""), CASE(n_seal_uprobe > o_seal_uprobe, CONCAT("SealUprobe+", TO_STRING(n_seal_uprobe - o_seal_uprobe), " "), ""), CASE(n_xattr_handle > o_xattr_handle, CONCAT("XattrHandle+", TO_STRING(n_xattr_handle - o_xattr_handle), " "), ""), CASE(n_exec_shared > o_exec_shared, CONCAT("ExecShared+", TO_STRING(n_exec_shared - o_exec_shared), " "), ""), CASE(n_seal_rlimit > o_seal_rlimit, CONCAT("SealRlimit+", TO_STRING(n_seal_rlimit - o_seal_rlimit), " "), ""))))
| KEEP host.name, host.boot.id, refusals_added, refused_by, last_seen
```

</details>

### <a id="shi-bpf-loads-refused"></a>Shirudo refused BPF program loads

`shi-bpf-loads-refused` · **medium** (risk 47) · every 1m, looks back 35m · ES|QL, logs-shirudo.health-*

MITRE ATT&CK: Defense Evasion: T1014 Rootkit

Something tried to load an unsigned BPF program, or to run bpf() commands Shirudo has not classified, and was refused. Shirudo's lockdown means only signed upatches run BPF, so any BPF-based agent on the host cannot work: it fails and usually retries. Measured with Elastic Defend on a test target: its host-isolation component loads a kprobe at start, is refused (`-EACCES`), exits with status 37, and systemd restarts it 16 times, about 118 LoadNotLoader and 50 BpfCommand refusals in ten minutes, and the agent reports DEGRADED. `refused_by` names the counters.

**Triage**
- A steady cadence (the same few counters rising in every window) is almost always a **crash-looping BPF agent**: check `systemctl status ElasticEndpoint falco tetragon`, cilium and anything that ships eBPF. It cannot run on a Shirudo-enforcing host by design; remove it or ship its function as a signed upatch.
- An irregular burst, or one that follows a login you do not recognise, is how a BPF rootkit or a tracing tool shows up: look at the host's process sessions around `last_seen`.
- Shirudo itself stays `ok`; the refusals are the lockdown working.

**Known false positives**

- Elastic Defend, Falco, Tetragon, Cilium, bcc/bpftrace and any other unsigned BPF tool: refused on every start, retried by their supervisors.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.health-*
| WHERE @timestamp >= NOW() - 30 minutes AND shirudo.tamper.total IS NOT NULL
| STATS older = MAX(shirudo.tamper.total) WHERE @timestamp < NOW() - 5 minutes,
        last_seen = MAX(@timestamp),
        o_load_not_loader = MAX(shirudo.tamper.load_not_loader) WHERE @timestamp < NOW() - 5 minutes,
        n_load_not_loader = MAX(shirudo.tamper.load_not_loader) WHERE @timestamp >= NOW() - 5 minutes,
        o_bpf_command = MAX(shirudo.tamper.bpf_command) WHERE @timestamp < NOW() - 5 minutes,
        n_bpf_command = MAX(shirudo.tamper.bpf_command) WHERE @timestamp >= NOW() - 5 minutes,
        o_map_create = MAX(shirudo.tamper.map_create) WHERE @timestamp < NOW() - 5 minutes,
        n_map_create = MAX(shirudo.tamper.map_create) WHERE @timestamp >= NOW() - 5 minutes,
        o_obj_get = MAX(shirudo.tamper.obj_get) WHERE @timestamp < NOW() - 5 minutes,
        n_obj_get = MAX(shirudo.tamper.obj_get) WHERE @timestamp >= NOW() - 5 minutes
  BY host.name, host.boot.id
| WHERE older IS NOT NULL
| EVAL refusals_added = COALESCE(n_load_not_loader, o_load_not_loader, 0) - COALESCE(o_load_not_loader, 0) + COALESCE(n_bpf_command, o_bpf_command, 0) - COALESCE(o_bpf_command, 0) + COALESCE(n_map_create, o_map_create, 0) - COALESCE(o_map_create, 0) + COALESCE(n_obj_get, o_obj_get, 0) - COALESCE(o_obj_get, 0)
| WHERE refusals_added > 0
| EVAL refused_by = TRIM(CONCAT(CASE(n_load_not_loader > o_load_not_loader, CONCAT("LoadNotLoader+", TO_STRING(n_load_not_loader - o_load_not_loader), " "), ""), CASE(n_bpf_command > o_bpf_command, CONCAT("BpfCommand+", TO_STRING(n_bpf_command - o_bpf_command), " "), ""), CASE(n_map_create > o_map_create, CONCAT("MapCreate+", TO_STRING(n_map_create - o_map_create), " "), ""), CASE(n_obj_get > o_obj_get, CONCAT("ObjGet+", TO_STRING(n_obj_get - o_obj_get), " "), "")))
| KEEP host.name, host.boot.id, refusals_added, refused_by, last_seen
```

</details>

### <a id="shi-sandbox-denied"></a>Sandbox blocked an operation

`shi-sandbox-denied` · **high** (risk 73) · every 1m, looks back 7m · query, logs-shirudo.block-*

MITRE ATT&CK: Initial Access: T1190 Exploit Public-Facing Application

app-sandbox refused an operation of a sandboxed application: it tried to run a program, reach an address, open a raw socket or create, rename or write a file its policy forbids. For a web application this is what an attacker with code execution does first (run a shell, write a web shell, phone home), and it was stopped. `shirudo.deny.target` names what was refused and `shirudo.deny.sandbox_names` the policy. Shirudo itself emits nothing on a refusal; these records come from the audit fork of app-sandbox.

**Triage**
- The process and its parent in the alert are the sandboxed application; look up its session in Session View when the host also runs kernel-obs-lineage.
- A refused `exec` or `create` of a script file right after a request to the application is the classic web-shell sequence.
- Nothing was executed or written: the refusal is the whole event. Check whether the application ran the same operation successfully before the sandbox loaded.

**Known false positives**

- A legitimate application behaviour the policy has not allowed yet: add it to sandbox.toml and re-sign.

<details><summary>Query</summary>

```kuery
event.provider : "app-sandbox-audit" and event.outcome : "failure"
```

</details>

### <a id="shi-integrity-refusals-rose"></a>Blocked a change to the running kernel

`shi-integrity-refusals-rose` · **critical** (risk 99) · every 1m, looks back 35m · ES|QL, logs-shirudo.health-*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

An integrity counter rose: something tried to change or read the running kernel through a path Shirudo's lockdown refuses (unsigned module, /dev/mem, kexec, MSR or PCI access, debugfs, kcore, bpf_probe_write_user...).

**Triage**
- `refused_by` names the integrity counters that rose and by how many (for example `DevMem+1 ModuleSignature+2`).
- These are refusals of operations that change or read the running kernel: unsigned modules, /dev/mem, kexec, MSR, PCI and I/O-port access, debugfs, kcore, `bpf_probe_write_user`. Nothing was changed; something on the host asked. Look at its process sessions around `last_seen` to find what.
- A host that asks in every window is a misconfigured tool or something probing the lockdown.

**Known false positives**

- Hardware or diagnostic tools run by an operator (firmware utilities, tools that read ACPI tables or /dev/mem) can trip these counters.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.health-*
| WHERE @timestamp >= NOW() - 30 minutes AND shirudo.integrity.total IS NOT NULL
| STATS older = MAX(shirudo.integrity.total) WHERE @timestamp < NOW() - 5 minutes,
        last_seen = MAX(@timestamp),
        o_module_signature = MAX(shirudo.integrity.module_signature) WHERE @timestamp < NOW() - 5 minutes,
        n_module_signature = MAX(shirudo.integrity.module_signature) WHERE @timestamp >= NOW() - 5 minutes,
        o_dev_mem = MAX(shirudo.integrity.dev_mem) WHERE @timestamp < NOW() - 5 minutes,
        n_dev_mem = MAX(shirudo.integrity.dev_mem) WHERE @timestamp >= NOW() - 5 minutes,
        o_efi_test = MAX(shirudo.integrity.efi_test) WHERE @timestamp < NOW() - 5 minutes,
        n_efi_test = MAX(shirudo.integrity.efi_test) WHERE @timestamp >= NOW() - 5 minutes,
        o_kexec_signature = MAX(shirudo.integrity.kexec_signature) WHERE @timestamp < NOW() - 5 minutes,
        n_kexec_signature = MAX(shirudo.integrity.kexec_signature) WHERE @timestamp >= NOW() - 5 minutes,
        o_pci_access = MAX(shirudo.integrity.pci_access) WHERE @timestamp < NOW() - 5 minutes,
        n_pci_access = MAX(shirudo.integrity.pci_access) WHERE @timestamp >= NOW() - 5 minutes,
        o_io_port = MAX(shirudo.integrity.io_port) WHERE @timestamp < NOW() - 5 minutes,
        n_io_port = MAX(shirudo.integrity.io_port) WHERE @timestamp >= NOW() - 5 minutes,
        o_msr = MAX(shirudo.integrity.msr) WHERE @timestamp < NOW() - 5 minutes,
        n_msr = MAX(shirudo.integrity.msr) WHERE @timestamp >= NOW() - 5 minutes,
        o_acpi_tables = MAX(shirudo.integrity.acpi_tables) WHERE @timestamp < NOW() - 5 minutes,
        n_acpi_tables = MAX(shirudo.integrity.acpi_tables) WHERE @timestamp >= NOW() - 5 minutes,
        o_device_tree = MAX(shirudo.integrity.device_tree) WHERE @timestamp < NOW() - 5 minutes,
        n_device_tree = MAX(shirudo.integrity.device_tree) WHERE @timestamp >= NOW() - 5 minutes,
        o_pcmcia_cis = MAX(shirudo.integrity.pcmcia_cis) WHERE @timestamp < NOW() - 5 minutes,
        n_pcmcia_cis = MAX(shirudo.integrity.pcmcia_cis) WHERE @timestamp >= NOW() - 5 minutes,
        o_tiocsserial = MAX(shirudo.integrity.tiocsserial) WHERE @timestamp < NOW() - 5 minutes,
        n_tiocsserial = MAX(shirudo.integrity.tiocsserial) WHERE @timestamp >= NOW() - 5 minutes,
        o_module_parameters = MAX(shirudo.integrity.module_parameters) WHERE @timestamp < NOW() - 5 minutes,
        n_module_parameters = MAX(shirudo.integrity.module_parameters) WHERE @timestamp >= NOW() - 5 minutes,
        o_mmiotrace = MAX(shirudo.integrity.mmiotrace) WHERE @timestamp < NOW() - 5 minutes,
        n_mmiotrace = MAX(shirudo.integrity.mmiotrace) WHERE @timestamp >= NOW() - 5 minutes,
        o_debugfs = MAX(shirudo.integrity.debugfs) WHERE @timestamp < NOW() - 5 minutes,
        n_debugfs = MAX(shirudo.integrity.debugfs) WHERE @timestamp >= NOW() - 5 minutes,
        o_xmon_write = MAX(shirudo.integrity.xmon_write) WHERE @timestamp < NOW() - 5 minutes,
        n_xmon_write = MAX(shirudo.integrity.xmon_write) WHERE @timestamp >= NOW() - 5 minutes,
        o_bpf_write_user = MAX(shirudo.integrity.bpf_write_user) WHERE @timestamp < NOW() - 5 minutes,
        n_bpf_write_user = MAX(shirudo.integrity.bpf_write_user) WHERE @timestamp >= NOW() - 5 minutes,
        o_dbg_write_kernel = MAX(shirudo.integrity.dbg_write_kernel) WHERE @timestamp < NOW() - 5 minutes,
        n_dbg_write_kernel = MAX(shirudo.integrity.dbg_write_kernel) WHERE @timestamp >= NOW() - 5 minutes,
        o_rtas_error_injection = MAX(shirudo.integrity.rtas_error_injection) WHERE @timestamp < NOW() - 5 minutes,
        n_rtas_error_injection = MAX(shirudo.integrity.rtas_error_injection) WHERE @timestamp >= NOW() - 5 minutes,
        o_xen_user_actions = MAX(shirudo.integrity.xen_user_actions) WHERE @timestamp < NOW() - 5 minutes,
        n_xen_user_actions = MAX(shirudo.integrity.xen_user_actions) WHERE @timestamp >= NOW() - 5 minutes,
        o_kcore = MAX(shirudo.integrity.kcore) WHERE @timestamp < NOW() - 5 minutes,
        n_kcore = MAX(shirudo.integrity.kcore) WHERE @timestamp >= NOW() - 5 minutes,
        o_hibernate_location = MAX(shirudo.integrity.hibernate_location) WHERE @timestamp < NOW() - 5 minutes,
        n_hibernate_location = MAX(shirudo.integrity.hibernate_location) WHERE @timestamp >= NOW() - 5 minutes,
        o_other = MAX(shirudo.integrity.other) WHERE @timestamp < NOW() - 5 minutes,
        n_other = MAX(shirudo.integrity.other) WHERE @timestamp >= NOW() - 5 minutes
  BY host.name, host.boot.id
| WHERE older IS NOT NULL
| EVAL refusals_added = COALESCE(n_module_signature, o_module_signature, 0) - COALESCE(o_module_signature, 0) + COALESCE(n_dev_mem, o_dev_mem, 0) - COALESCE(o_dev_mem, 0) + COALESCE(n_efi_test, o_efi_test, 0) - COALESCE(o_efi_test, 0) + COALESCE(n_kexec_signature, o_kexec_signature, 0) - COALESCE(o_kexec_signature, 0) + COALESCE(n_pci_access, o_pci_access, 0) - COALESCE(o_pci_access, 0) + COALESCE(n_io_port, o_io_port, 0) - COALESCE(o_io_port, 0) + COALESCE(n_msr, o_msr, 0) - COALESCE(o_msr, 0) + COALESCE(n_acpi_tables, o_acpi_tables, 0) - COALESCE(o_acpi_tables, 0) + COALESCE(n_device_tree, o_device_tree, 0) - COALESCE(o_device_tree, 0) + COALESCE(n_pcmcia_cis, o_pcmcia_cis, 0) - COALESCE(o_pcmcia_cis, 0) + COALESCE(n_tiocsserial, o_tiocsserial, 0) - COALESCE(o_tiocsserial, 0) + COALESCE(n_module_parameters, o_module_parameters, 0) - COALESCE(o_module_parameters, 0) + COALESCE(n_mmiotrace, o_mmiotrace, 0) - COALESCE(o_mmiotrace, 0) + COALESCE(n_debugfs, o_debugfs, 0) - COALESCE(o_debugfs, 0) + COALESCE(n_xmon_write, o_xmon_write, 0) - COALESCE(o_xmon_write, 0) + COALESCE(n_bpf_write_user, o_bpf_write_user, 0) - COALESCE(o_bpf_write_user, 0) + COALESCE(n_dbg_write_kernel, o_dbg_write_kernel, 0) - COALESCE(o_dbg_write_kernel, 0) + COALESCE(n_rtas_error_injection, o_rtas_error_injection, 0) - COALESCE(o_rtas_error_injection, 0) + COALESCE(n_xen_user_actions, o_xen_user_actions, 0) - COALESCE(o_xen_user_actions, 0) + COALESCE(n_kcore, o_kcore, 0) - COALESCE(o_kcore, 0) + COALESCE(n_hibernate_location, o_hibernate_location, 0) - COALESCE(o_hibernate_location, 0) + COALESCE(n_other, o_other, 0) - COALESCE(o_other, 0)
| WHERE refusals_added > 0
| EVAL refused_by = TRIM(CONCAT(CONCAT(CASE(n_module_signature > o_module_signature, CONCAT("ModuleSignature+", TO_STRING(n_module_signature - o_module_signature), " "), ""), CASE(n_dev_mem > o_dev_mem, CONCAT("DevMem+", TO_STRING(n_dev_mem - o_dev_mem), " "), ""), CASE(n_efi_test > o_efi_test, CONCAT("EfiTest+", TO_STRING(n_efi_test - o_efi_test), " "), ""), CASE(n_kexec_signature > o_kexec_signature, CONCAT("KexecSignature+", TO_STRING(n_kexec_signature - o_kexec_signature), " "), ""), CASE(n_pci_access > o_pci_access, CONCAT("PciAccess+", TO_STRING(n_pci_access - o_pci_access), " "), ""), CASE(n_io_port > o_io_port, CONCAT("IoPort+", TO_STRING(n_io_port - o_io_port), " "), ""), CASE(n_msr > o_msr, CONCAT("Msr+", TO_STRING(n_msr - o_msr), " "), ""), CASE(n_acpi_tables > o_acpi_tables, CONCAT("AcpiTables+", TO_STRING(n_acpi_tables - o_acpi_tables), " "), ""), CASE(n_device_tree > o_device_tree, CONCAT("DeviceTree+", TO_STRING(n_device_tree - o_device_tree), " "), ""), CASE(n_pcmcia_cis > o_pcmcia_cis, CONCAT("PcmciaCis+", TO_STRING(n_pcmcia_cis - o_pcmcia_cis), " "), ""), CASE(n_tiocsserial > o_tiocsserial, CONCAT("Tiocsserial+", TO_STRING(n_tiocsserial - o_tiocsserial), " "), ""), CASE(n_module_parameters > o_module_parameters, CONCAT("ModuleParameters+", TO_STRING(n_module_parameters - o_module_parameters), " "), ""), CASE(n_mmiotrace > o_mmiotrace, CONCAT("Mmiotrace+", TO_STRING(n_mmiotrace - o_mmiotrace), " "), ""), CASE(n_debugfs > o_debugfs, CONCAT("Debugfs+", TO_STRING(n_debugfs - o_debugfs), " "), ""), CASE(n_xmon_write > o_xmon_write, CONCAT("XmonWrite+", TO_STRING(n_xmon_write - o_xmon_write), " "), ""), CASE(n_bpf_write_user > o_bpf_write_user, CONCAT("BpfWriteUser+", TO_STRING(n_bpf_write_user - o_bpf_write_user), " "), "")), CONCAT(CASE(n_dbg_write_kernel > o_dbg_write_kernel, CONCAT("DbgWriteKernel+", TO_STRING(n_dbg_write_kernel - o_dbg_write_kernel), " "), ""), CASE(n_rtas_error_injection > o_rtas_error_injection, CONCAT("RtasErrorInjection+", TO_STRING(n_rtas_error_injection - o_rtas_error_injection), " "), ""), CASE(n_xen_user_actions > o_xen_user_actions, CONCAT("XenUserActions+", TO_STRING(n_xen_user_actions - o_xen_user_actions), " "), ""), CASE(n_kcore > o_kcore, CONCAT("Kcore+", TO_STRING(n_kcore - o_kcore), " "), ""), CASE(n_hibernate_location > o_hibernate_location, CONCAT("HibernateLocation+", TO_STRING(n_hibernate_location - o_hibernate_location), " "), ""), CASE(n_other > o_other, CONCAT("Other+", TO_STRING(n_other - o_other), " "), ""))))
| KEEP host.name, host.boot.id, refusals_added, refused_by, last_seen
```

</details>

### <a id="shi-verdict-tampered"></a>Host verdict is tampered or LSM is off

`shi-verdict-tampered` · **critical** (risk 99) · every 1m, looks back 6m · query, logs-shirudo.health-*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

The host's own status keepalive reports `tampered` or `lsm-off`: the measured chain no longer matches, the keyring is not sealed, or the LSM link is gone. Shirudo's enforcement may no longer hold on this host.

Follow Shirudo's incident-tampered runbook: do not trust anything the host reports, verify with `shirudo attest verify` from the operator host.

<details><summary>Query</summary>

```kuery
shirudo.health.verdict : ("tampered" or "lsm-off")
```

</details>

### <a id="shi-verdict-degraded"></a>Host verdict is degraded or pending

`shi-verdict-degraded` · **low** (risk 21) · every 1m, looks back 6m · query, logs-shirudo.health-*

MITRE ATT&CK: n/a (health or hygiene rule)

The keepalive reports `degraded`, `init-pending` or `reboot-pending`: a condition is at WARN or a config activation waits for a reboot.

**Triage**
- Open the host's latest keepalive: its seven conditions (LSM, keyring, chain, upatches, TPM, config, XDP) show which one is at WARN.
- `init-pending` and `reboot-pending` mean a configuration activation is waiting for a reboot and clear by themselves afterwards.
- Not an incident on its own; compare with *Host verdict is tampered or LSM is off* (critical).

**Known false positives**

- A planned configuration change waiting for a reboot.

<details><summary>Query</summary>

```kuery
shirudo.health.verdict : ("degraded" or "init-pending" or "reboot-pending")
```

</details>

### <a id="shi-keepalive-silent"></a>Host stopped sending Shirudo keepalives

`shi-keepalive-silent` · **medium** (risk 47) · every 5m, looks back 1d · ES|QL, logs-shirudo.health-*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

A host that reported in the last day sent no keepalive for 10 minutes: it is down, its timer or network path is broken, or an attacker with root stopped the export. A rule cannot match an event that never arrives, so this compares the last keepalive of every known host with the clock. Keepalives wait up to 30 s for the config lock during a tree sync; size the threshold to your syncs.

**Triage**
- Check the host first: is it up, is Shirudo's export timer running, can it reach the collector (TLS 1.3 with a post-quantum key exchange), and is the collector up?
- One silent host among healthy ones may have been stopped on purpose: telemetry is the target's own account and root can stop it.
- The whole fleet going silent at once points at the collector or the network.

**Known false positives**

- Planned reboots and maintenance. A collector restart silences every host for its duration.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.health-*
| WHERE @timestamp > NOW() - 1 day
| STATS last_seen = MAX(@timestamp) BY host.name
| WHERE last_seen < NOW() - 10 minutes
| KEEP host.name, last_seen
```

</details>

## Hunts: what kernel-obs observed

Single events worth a look, from the exec, network, privilege and file tables.

### <a id="shi-imds-access"></a>Process contacted the cloud metadata service

`shi-imds-access` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.network-*

MITRE ATT&CK: Credential Access: T1552 Unsecured Credentials / T1552.005 Cloud Instance Metadata API

kernel-obs recorded a process reaching the instance metadata address (169.254.169.254 / fd00:ec2::254). On a host that does not expect it this is the first step of credential theft from the instance role.

**Triage**
- `process.name`, the pid and `destination.ip` say who. Look the same pid up in `logs-shirudo.process-*` (Session View) for its command line and session.
- Cloud agents and SDKs read the metadata service at start-up; an interactive shell or a web application worker doing it is the concern.
- Work out what the instance role can reach, and rotate its credentials if the access was not expected.

**Known false positives**

- Cloud agents, SDKs and instance bootstrap tooling read the metadata service by design.

<details><summary>Query</summary>

```kuery
event.action : "watchlist_connect" and shirudo.watch.category : "cloud-metadata"
```

</details>

### <a id="shi-cred-anomaly"></a>Process holds root with nothing to explain it

`shi-cred-anomaly` · **high** (risk 73) · every 1m, looks back 7m · query, logs-shirudo.privilege-*

MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation

kernel-obs saw a task gain root credentials without an exec or setuid that accounts for it: a credential anomaly, the signature of a kernel privilege-escalation exploit.

**Triage**
- A task gained root credentials with no exec or setuid to account for it, the signature of a kernel privilege-escalation exploit.
- Look at the process and the session it ran in during the minutes before, and compare the host's kernel with the *Shirudo — CVE exposure* dashboard.
- Treat it as an incident until explained: root on this host may now belong to someone else.

**Known false positives**

- Unusual credential handling by container runtimes or other privileged system software can look like this: review the process before dismissing.

<details><summary>Query</summary>

```kuery
shirudo.privilege.kind : "cred_anomaly"
```

</details>

### <a id="shi-ptrace-attach"></a>Process attached to another with ptrace

`shi-ptrace-attach` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.privilege-*

MITRE ATT&CK: Defense Evasion: T1055 Process Injection / T1055.008 Ptrace System Calls

A process attached to another with ptrace: debuggers do this, so do credential dumpers and code injectors.

**Triage**
- `process.name` is the tracer. Check what it attached to: processes that hold credentials (sshd, a shell with agent forwarding, a browser) matter most.
- A debugger run by an operator at the same time is the common explanation: compare with the session in Session View.
- A tracer that is not a debugger (curl, python, a binary from /tmp) deserves a closer look.

**Known false positives**

- Debuggers and tracers (gdb, strace) used by an operator.

<details><summary>Query</summary>

```kuery
shirudo.privilege.kind : "ptrace_attach"
```

</details>

### <a id="shi-kernel-load"></a>Kernel module or kernel data loaded

`shi-kernel-load` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.privilege-*

MITRE ATT&CK: Persistence: T1547 Boot or Logon Autostart Execution / T1547.006 Kernel Modules and Extensions

kernel-obs recorded a kernel module request, a kernel file read or a kernel data load: persistence in the kernel, or a driver the host did not have before.

**Triage**
- `shirudo.privilege.kind` says what happened: `module_request`, `kernel_read_file` or `kernel_load_data`.
- On a Shirudo host unsigned modules are refused (and counted by *Blocked a change to the running kernel*); a signed one still deserves an explanation if nobody installed a driver.
- One hit per upatch load on the target is expected (`kernel_load_data`).

**Known false positives**

- Firmware and driver loads at boot or on device hot-plug.
- Loading or replacing a Shirudo upatch reads kernel data itself (kernel_load_data); expect one hit per load on the target.

<details><summary>Query</summary>

```kuery
shirudo.privilege.kind : ("module_request" or "kernel_load_data" or "kernel_read_file")
```

</details>

### <a id="shi-sensitive-file-write"></a>Credential or persistence file opened for writing

`shi-sensitive-file-write` · **high** (risk 73) · every 1m, looks back 7m · query, logs-shirudo.file-*

MITRE ATT&CK: Persistence: T1098 Account Manipulation / T1098.004 SSH Authorized Keys

A process opened a watched credential or persistence file (authorized_keys, sudoers, shadow, private keys, .netrc, .git-credentials...) for writing.

**Triage**
- `file.path` and `process.name` say who wrote what. A package manager or `useradd` during provisioning is expected; `bash` or `python` writing `authorized_keys` right after an unusual login is persistence.
- Check the session in `logs-shirudo.process-*` (same host, same time) for the login and the commands around it.
- Review the file's current content on the host.

**Known false positives**

- Package managers, useradd/passwd and configuration management.

<details><summary>Query</summary>

```kuery
event.category : "file" and shirudo.file.mode : ("w" or "rw")
```

</details>

### <a id="shi-raw-socket"></a>Packet or XDP socket created

`shi-raw-socket` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.network-*

MITRE ATT&CK: Credential Access: T1040 Network Sniffing

A process created an AF_PACKET or AF_XDP socket: packet capture, or a custom network stack.

**Triage**
- `process.name`, the pid and the session show who. `tcpdump`, DHCP clients and monitoring agents are expected; an unexpected binary opening a packet socket is sniffing or running its own network stack.
- `shirudo.socket.family` says `packet` or `xdp`.

**Known false positives**

- tcpdump, DHCP clients and network monitoring agents.

<details><summary>Query</summary>

```kuery
shirudo.socket.operation : "create" and shirudo.socket.family : ("packet" or "xdp")
```

</details>

## Sessions: process lineage

Alerts on the `process` stream carry the session fields, so each opens in Kibana's Session View.

### <a id="shi-proc-imds-cmdline"></a>Command line targets the cloud metadata service

`shi-proc-imds-cmdline` · **high** (risk 73) · every 1m, looks back 7m · query, logs-shirudo.process-*

MITRE ATT&CK: Credential Access: T1552 Unsecured Credentials / T1552.005 Cloud Instance Metadata API

A process was started with the instance metadata address (169.254.169.254) in its arguments: a user or script reading instance role credentials by hand. Unlike the network watch-list rule, this one knows the full command line and the session it ran in.

**Triage**
- `process.command_line` and the Session View show who ran it and from which login.
- Provisioning scripts read the metadata service by hand too; an interactive session doing it is the concern.
- Pair it with *Process contacted the cloud metadata service* for the connection itself.

**Known false positives**

- Provisioning and bootstrap scripts that call the metadata service from the command line.

<details><summary>Query</summary>

```kuery
event.action : "exec" and process.command_line : *169.254.169.254*
```

</details>

### <a id="shi-proc-exec-from-tmp"></a>Program executed from a world-writable directory

`shi-proc-exec-from-tmp` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.process-*

MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter

A process was executed from /tmp, /var/tmp or /dev/shm: where droppers and exploit payloads usually run from.

**Triage**
- `process.executable`, its parent and the Session View show how it got there: a download followed by an exec is the pattern.
- Inspect the file while it still exists; droppers often remove themselves.
- Build tools and installers on developer hosts run from temporary directories routinely.

**Known false positives**

- Installers and build tools that run from a temporary directory.

<details><summary>Query</summary>

```kuery
event.action : "exec" and process.executable : (/tmp/* or /var/tmp/* or /dev/shm/*)
```

</details>

### <a id="shi-proc-reverse-shell"></a>Shell with a network redirect on its command line

`shi-proc-reverse-shell` · **high** (risk 73) · every 1m, looks back 7m · query, logs-shirudo.process-*

MITRE ATT&CK: Execution: T1059 Command and Scripting Interpreter / T1059.004 Unix Shell

A process command line contains /dev/tcp/ or /dev/udp/, the bash idiom for a reverse shell or a raw connection.

**Triage**
- The Session View shows the shell, its parent and what ran before and after: how the attacker got in and what they did next.
- Find the destination in `logs-shirudo.network-*` for the same host and time.
- Treat it as an incident and contain the host through your usual process, outside this integration.

**Known false positives**

- Administration scripts that use bash's /dev/tcp for port checks or health probes.

<details><summary>Query</summary>

```kuery
event.action : "exec" and process.command_line : (*dev/tcp/* or *dev/udp/*)
```

</details>

## Telemetry health

Whether the data can be trusted.

### <a id="shi-table-overflow"></a>Telemetry table overflowed

`shi-table-overflow` · **medium** (risk 47) · every 1m, looks back 7m · query, logs-shirudo.*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

A kernel-obs table refused allocations, an export was left unfinished, or the decoder had to drop records to stay under the 1 MiB record limit: records were lost, a blind spot an attacker can create on purpose by flooding distinct executables or peers.

**Triage**
- `shirudo.map.name` names the table that lost records; `shirudo.interval.overflow`, `lost` and `dropped` say how: refused allocations, an unfinished export, or records dropped to stay under the 1 MiB OTLP limit.
- Records for that window are missing. An attacker can create this blind spot on purpose by flooding distinct executables or peers, so look at what the host was doing then.
- Busy hosts: raise `map_export.log_record_max_bytes` in the signed config (at most 8 MiB).

**Known false positives**

- A busy host that legitimately exceeds the per-snapshot limit (about 640 process records per 5 seconds).

<details><summary>Query</summary>

```kuery
shirudo.interval.overflow > 0 or shirudo.interval.lost > 0 or shirudo.interval.dropped > 0
```

</details>

## CVE exposure

Read the documents the exposure job and the reproducer runner write; see [cve-exposure.md](cve-exposure.md).

### <a id="shi-cve-shield-failing"></a>Exploit got through a loaded blocker

`shi-cve-shield-failing` · **critical** (risk 99) · every 5m, looks back 12m · query, logs-shirudo.exposure-*

MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation

A reproducer for a CVE ran on a canary host while a Shirudo blocker for that CVE was loaded, and the exploit worked. The blocker is not stopping it on this host: the host is exploitable until it is patched, whatever its inventory says.

**Triage**
- `shirudo.exposure.reason` names the blocker and the run. The raw run is in `logs-shirudo.validation-*` (same host and CVE).
- A blocker covers only the paths it names; check whether the vendor's reproducer exercises a path the blocker does not.
- Patch the kernel; do not rely on the shield.

<details><summary>Query</summary>

```kuery
shirudo.exposure.verdict : "shield_failing"
```

</details>

### <a id="shi-cve-kev-exposed"></a>Known-exploited CVE with no working shield

`shi-cve-kev-exposed` · **high** (risk 73) · every 5m, looks back 12m · query, logs-shirudo.exposure-*

MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation

A CVE on CISA's Known Exploited Vulnerabilities list applies to this host's kernel (by NVD's version ranges) and nothing that prevents it is loaded: no blocker, the claimed shield is not loaded, is excluded by its selector, or the host reports tampering. `shirudo.exposure.reason` says which.

**Triage**
- KEV means exploitation has been seen in the wild; `shirudo.exposure.kev_due` is CISA's remediation date.
- Version ranges are upstream facts; a vendor kernel may carry a backport. Run `validate_cve.py` on a canary host of the same build to find out.
- `shirudo.exposure.protection_state` says why the shield does not count.

**Known false positives**

- A distro kernel with a backported fix reads as in range here: the reproducer on a canary of the same build settles it.

<details><summary>Query</summary>

```kuery
shirudo.exposure.kev : true and shirudo.exposure.verdict : ("exposed" or "shield_untrusted")
```

</details>

### <a id="shi-cve-inventory-mismatch"></a>Host's shield inventory does not match its keepalive

`shi-cve-inventory-mismatch` · **medium** (risk 47) · every 5m, looks back 20m · ES|QL, logs-shirudo.exposure-*

MITRE ATT&CK: Defense Evasion: T1562 Impair Defenses

For 15 minutes every exposure run found that the list of loaded upatches the host exported does not hash to the set digest its own keepalive carries. Either the host loads and unloads upatches the exporter has not caught up with, the exporter is broken, or something is reporting a list that is not true. Until it matches, what the host has loaded is unknown and its CVE verdicts read `unknown`.

**Triage**
- `exposure.py` recomputes the digest of the host's exported upatch list (SHA256 over the name-sorted `<payload sha256> <name>` listing) and compares it with the `set_sha256` in the host's own keepalive.
- A persistent mismatch is a broken or stopped exporter, or a list that is not true.
- Until it verifies, the host's CVE verdicts read `unknown`.

**Known false positives**

- The inventory exporter timer is not installed or has stopped on that host (`inventory_install.sh`).

<details><summary>Query</summary>

```sql
FROM logs-shirudo.exposure-*
| WHERE @timestamp > NOW() - 15 minutes AND shirudo.exposure.health.age_s < 300
| STATS runs = COUNT_DISTINCT(shirudo.exposure.run_id), unverified = COUNT_DISTINCT(shirudo.exposure.run_id) WHERE shirudo.exposure.inventory.verified == false,
        last_seen = MAX(@timestamp) BY host.name
| WHERE runs >= 3 AND unverified == runs
| KEEP host.name, runs, unverified, last_seen
```

</details>

### <a id="shi-cve-validation-unexpected"></a>Reproducer did not confirm the blocker

`shi-cve-validation-unexpected` · **medium** (risk 47) · every 5m, looks back 12m · query, logs-shirudo.validation-*

MITRE ATT&CK: Privilege Escalation: T1068 Exploitation for Privilege Escalation

A reproducer ran on a canary host with a blocker for the CVE loaded, and did not report BLOCKED (SAFE, UNSUPPORTED or an error). The shield is loaded but did not refuse what it is meant to refuse, so its claim is unconfirmed on this host.

**Triage**
- `shirudo.validation.result`: `SAFE` with the blocker loaded can simply mean the kernel is not vulnerable (outside the CVE's range); `UNSUPPORTED` and `ERROR` mean the reproducer could not run.
- Compare with the same host's run before the blocker was loaded.
- Only CVE-2026-31431 has a reproducer today.

**Known false positives**

- A kernel outside the CVE's affected range: the reproducer prints SAFE with or without the blocker.

<details><summary>Query</summary>

```kuery
shirudo.validation.shield_state : "loaded" and shirudo.validation.result : ("SAFE" or "UNSUPPORTED" or "ERROR")
```

</details>

### <a id="shi-cve-exposure-stale"></a>CVE exposure job stopped

`shi-cve-exposure-stale` · **medium** (risk 47) · every 5m, looks back 1d · ES|QL, logs-shirudo.exposure-*

MITRE ATT&CK: n/a (health or hygiene rule)

No exposure run has written documents for 15 minutes in a namespace that had them in the last day. The dashboard would keep showing the last verdicts as if they were current.

Restart it with `python3 scripts/exposure.py --loop 300` (or `jobs.sh start`). The simulated namespace is excluded on purpose.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.exposure-*
| WHERE @timestamp > NOW() - 1 day AND data_stream.namespace != "sim"
| STATS last_run = MAX(@timestamp) BY data_stream.namespace
| WHERE last_run < NOW() - 15 minutes
| KEEP data_stream.namespace, last_run
```

</details>

### <a id="shi-cve-advisory-stale"></a>CVE advisory data is stale

`shi-cve-advisory-stale` · **low** (risk 21) · every 30m, looks back 1h · ES|QL, logs-shirudo.exposure-*

MITRE ATT&CK: n/a (health or hygiene rule)

The NVD, CISA KEV and EPSS data the exposure verdicts rest on was fetched more than 48 hours ago. A CVE added to KEV since then is not reflected.

Run `python3 scripts/advisories.py --force`; `exposure.py` reads the refreshed cache on its next run.

<details><summary>Query</summary>

```sql
FROM logs-shirudo.exposure-*
| WHERE @timestamp > NOW() - 1 hour AND data_stream.namespace != "sim"
| STATS fetched = MAX(shirudo.exposure.advisory_fetched)
| WHERE fetched < NOW() - 48 hours
| KEEP fetched
```

</details>
