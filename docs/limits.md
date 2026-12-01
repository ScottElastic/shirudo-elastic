# Limits, Elastic Defend and what is verified

## Capacity and limits (measured on a real target)

- **One snapshot may not exceed 1 MiB of OTLP** (`map_export.log_record_max_bytes`, default 1,048,576, at most 8 MiB). Shirudo refuses a larger
  one whole (`Argument list too long`) and the interval is lost. A pruned lineage record is ~1.4 KB (exec) or ~1.1 KB (exit) in OTLP.
- **The decoder sandbox allows 1,000,000 Lua VM instructions per snapshot** with the JIT off, and has no `string.gsub/find/match`.
  The `proc` decoder spends about 650 per record, so the size limit binds first: **about 640 records per 5-second snapshot**, about 130
  process events per second. Past that it drops exits first, then execs, and reports `shirudo.interval.dropped`; rule *Telemetry
  table overflowed* alerts on it. Hosts with bursts raise `map_export.log_record_max_bytes` in the signed config.
- A burst of 300 `/bin/true` executions on the test target: 300 of 300 execs delivered, 205 of 300 exits (the rest dropped by design and counted).
- The `kernel-obs` tables count refused allocations (`overflow`) and unfinished exports (`lost`), not records lost to a buffer flip.
- Shirudo's map-export timer **drains the tables every 5 seconds even with no destination**, writing them to the journal. A target with no
  collector configured loses what it observed.
- An exec by name is recorded as the caller wrote it (`./payload`); `obs_proc_path` resolves the absolute path first, so
  `process.executable` is `/tmp/shirudo-demo/payload`. For scripts the interpreter is the executable and the script is in the arguments.
- Processes that started before the upatch loaded have no exec event; an exit record carries session fields only if the exec was seen.
- **Run every generated ES|QL rule query on the cluster** (`gen_rules.py --check`, and preflight reports a rule whose last execution failed): `CONCAT` needs two arguments, so a rule with four counters
  failed on every run and simply never alerted, which looks like silence.
- Telemetry is the target's own account: root on the target can stop it or forge it. The rules say where to look, not what is proven.
- **Elastic Defend cannot run on a Shirudo-enforcing host** (measured, below). Elastic Agent itself can.

## Elastic Defend next to Shirudo (measured 2026-11-25)

Elastic Agent 9.5.7 with Elastic Defend (9.6.1, data-collection preset, session data on) was enrolled on a Shirudo target (kernel `7.4-shirudo-ci-20261123`, both of our upatches loaded).

- **Defend never starts.** Its host-isolation component loads a kprobe on the connect path; libbpf's first call fails with `-EACCES. Couldn't load trivial BPF program`
  (`Tux_HostIsolation.cpp: EbpfLoadKprobeConnectHook returned [Failure in an external software component]`). Endpoint treats that as fatal: exit status 37, `systemd` restarts it
  16 times, then gives up ("Start request repeated too quickly"). Fleet shows the agent DEGRADED ("endpoint missed 8 check-ins"). **Zero** Defend events arrived.
- **Shirudo is unharmed.** All 31 keepalives of the period said `ok`. The refusals are the lockdown doing its job: `LoadNotLoader` 15 → 151, `BpfCommand` 12 → 68 in about ten minutes.
- **Elastic Agent itself is fine.** Its own monitoring beats ran under Shirudo and their metrics arrived. Only the BPF-based Endpoint component is blocked.
- **The consequence for detection:** a crash-looping BPF agent trips the same counters as tampering, so the original single rule alerted *high* on Defend. It is now two rules ([rules.md](rules.md)).
- So Shirudo does not replace Defend (no malware, ransomware or memory protection, no response actions, no hashes) and the two cannot share a host. On Shirudo hosts use `kernel-obs-lineage`
  for process visibility (capped at ~640 events per 5 s), and Elastic Agent without Defend (logs, metrics, auditd over netlink) for the rest. Estates with both should keep them on different hosts;
  the `process` stream uses Defend's ECS fields, so Session View and cross-host rules work on both.

## Verified, and what is not yet

Verified (run `python3 scripts/preflight.py`; the tests are in `scripts/` and `tests/`):

- **11 ingest pipelines: 246 assertions** (`test_pipelines.py`, `_simulate`, writes nothing), including entity-id lineage across parent, session
  leader and entry leader.
- **End to end OTLP → collector → Elasticsearch → pipeline: 238 field assertions** (`replay.py`).
- **CVE verdict logic: 133 checks over 24 table-driven cases**, one per verdict and edge (stale evidence, kernel changed, pinned hash mismatch, selector exclusion), including that every verdict has a case (`../tests/exposure_test.py`; a deliberately broken `assess()` fails 21 of them).
- **CVE validation on a real target.** Reproducer `SAFE` without the shield, `BLOCKED` with `af-alg-block` loaded; the sysctl it flips is restored; the inventory verified against the keepalive digest; four of the six CVE rules fired on the simulated fleet on the hosts they should (known-exploited ×2, exploit got through, inventory mismatch, reproducer did not confirm) and on no other; the two staleness rules stay quiet while the job is healthy, and their queries return the right row when their thresholds are shifted.
- **A real Shirudo target** (Lima VM, software-emulated, TPM via swtpm, kernel `7.4-shirudo-ci-20261123`): keepalives arrive over **TLS 1.3 with
  `X25519MLKEM768`**, the post-quantum-only handshake Shirudo insists on, into a contrib collector; process, exec, network, privilege and
  file records follow. Tens of thousands of documents, no pipeline errors.
- **Block alert on real refusals.** After an unsigned `BPF_PROG_LOAD` (×3, `EACCES`), `umount` of the private bpffs and `rm` of the eventlog
  (denied even to root), the alert read `refused_by: LoadNotLoader+9 BpfCommand+2 BpffsUmount+1 SealUnlink+1`.
- **The lineage upatch passes the kernel's BPF verifier and runs** (39 programs, 21 maps). Eight rules fired on the real host.
- **Sandbox refusals on a real target.** `app-sandbox-audit` (14 programs) loaded beside the lineage upatch. A sandboxed binary's refused `exec` of `id`, `.php`/`.sh` creates and
  connects to 8.8.8.8 and 1.1.1.1 became `block` documents (`event.outcome: failure`, `event.type: denied`) and three `Sandbox blocked an operation` alerts; loopback was
  correctly not refused.
- **The three dashboards install from the package** (Managed badge) into the project space.
- **The rules install from the package.** Kibana offers a custom package's `security_rule` assets in *Add Elastic rules*; `deploy.py rules` installs them as prebuilt rules (shown as
  *Elastic rules (23)*), enables them, and upgrades them when a rule's version moves (tested: a changed rule became `_2` and arrived as an upgrade). All 12 rules the simulation
  exercises fired from the packaged copies, none with a failed run (`img/rules-packaged.png`).
- **Session View in the Kibana UI** (`img/real-3-session-view.png`): `sshd-session started by root`, then the commands of the session, with
  the `curl` to the metadata service and the `/dev/tcp` shell flagged by their alerts. The alert's row action opens it.

Not yet done:

- TPM quote verification (until then `trust` is `self_reported`), the tree's `mask` as a better source than the lab inventory, a software inventory for application CVEs, reproducers for the other CVEs.
- CVE-blocker refusals (`cve-*-block`): Shirudo emits nothing and only `app-sandbox` was forked.
- Elastic Agent as the receiver (needs `unroll` in EDOT), exporting through the signed config rather than the test bundle's settings, a multi-host run.
- An upstream issue or PR (Shirudo requires a human DCO sign-off, and nothing here has been published).
