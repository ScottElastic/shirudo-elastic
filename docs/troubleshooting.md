# Troubleshooting

Start with `python3 scripts/preflight.py` (read-only): every failing check names its fix. Then this table.

| Symptom | Cause | Fix |
|---|---|---|
| No alerts after `sim.py fire ...` | rules run every minute and look back 6 to 7 minutes (the block rules 35); the block rules also need 5+ minutes of baseline per boot | `python3 sim.py baseline` first, wait one or two minutes, `python3 sim.py status` |
| A rule never alerts, no error anywhere | its ES\|QL query failed on every run (a `CONCAT` with fewer than two arguments did exactly this) | `python3 scripts/gen_rules.py --check` runs every generated query on the cluster; preflight reports a rule whose last execution failed |
| Host never appears in `logs-shirudo.health-*` | collector not running, wrong namespace, TLS not trusted by the target, or the target's signed config names no endpoint | `python3 collector.py status` and `logs`; `map_export.otel_endpoint` in the target's config; the target must trust your CA ([connect-target.md](connect-target.md)) |
| Keepalives arrive but `event.original` is missing | Fleet's final pipeline strips it unless `preserve_original_event` is set | keepalives set it; if you feed the stream another way, set it too |
| Snapshot export fails with `Argument list too long` and the interval is lost | one snapshot exceeded `map_export.log_record_max_bytes` (1 MiB default, 8 MiB at most) | raise it in the signed config; see [limits.md](limits.md) |
| `upatch map --all` fails with `Operation not supported` and the whole export cycle aborts | a task-storage map whose name does not start with `obs_i_` | name task-storage maps `obs_i_*`; Shirudo skips those when exporting |
| Session View tab is empty or 404 | the alert lacks `process.entry_leader.*` (not a process-lineage alert), or its source stream was deleted while the alert was open | `python3 scripts/check_session_view.py`; close alerts before deleting a stream, wait a rule interval, close again, then delete (`verify.py cleanup`); `verify.py orphans` finds the rest |
| Elastic Defend DEGRADED on a Shirudo host, *BPF loads refused* alert | Defend loads BPF, Shirudo refuses; Endpoint exits with status 37 and systemd gives up after 16 restarts | expected, see [limits.md](limits.md); use Elastic Agent without Defend on those hosts |
| Dates show a day early in a dashboard table | ES\|QL `DATE_FORMAT` and Lens tables follow the browser's timezone | store calendar dates as `keyword` |
| `elastic-package lint` fails with SVR00002 or SVR00004 | a packaged dashboard carries saved-object references or no dashboard filter | packaged dashboards may not carry references and must carry a filter; a markdown header panel becomes the description |
| ES\|QL parse error at `last =` or `first =` | `Last` and `First` are reserved words | name the aggregate something else |
| Collector start fails: no `unroll` processor | not the contrib distribution | `scripts/setup-tools.sh` (or use an `otelcol-contrib` build), and Go 1.24+ for the post-quantum handshake |
| Target connects and then TLS fails | the target accepts only a post-quantum key exchange (`X25519MLKEM768` or `SecP256r1MLKEM768`); a collector built with an older Go cannot offer it | use `otelcol-contrib` 0.166 or later |
| `deploy.py rules` disables my imported rules | it disables enabled `shi-*` twins of the packaged `shirudo-*` rules | use one rule route only ([install.md](install.md)) |
| A reproducer left the host with a changed sysctl | the vendor reproducer for CVE-2026-31431 writes `crypto.af_alg_restrict=0` and does not restore it | `validate_cve.py` wraps and restores it; on any other path, restore the value yourself |

## Engine notes

Things learned the hard way while building this; useful if you extend the package, the collector config or the upatches.

- The collector's `ParseJSON` turns integers into doubles (`5461.0`); the pipelines' number parser must accept that.
- Fleet's final pipeline strips `event.original` unless the document carries `preserve_original_event`. Keepalives always do, because the TPM
  quote covers those exact bytes.
- Collector 0.166's Elasticsearch exporter has no `mapping.mode`; set the scope attribute `elastic.mapping.mode`.
- A package can ship data streams with mappings and pipelines and no inputs, which is what collector-fed data needs.
- **Rules as package assets:** the manifest must declare `conditions.elastic.capabilities: [security]`. Fleet stores each as a `security-rule` saved object with id `<rule_id>_<version>`; Kibana's
  prebuilt-rules API treats it like Elastic's own (`/internal/detection_engine/prebuilt_rules/installation/_review|_perform`, `upgrade/_review|_perform`; the upgrade review takes no `filter`, the
  install one takes `filter.term`). Installed rules are `immutable` with `rule_source: external`; a UI edit marks them *Modified* and can conflict with a later upgrade. Packaged rule ids are
  `shirudo-*`, so the older API-deployed `shi-*` rules can sit beside them (disabled).
- The keepalive's `set_sha256` is `SHA256` of the name-sorted listing `[java ]<payload sha256> <name>\n` of the loaded upatches (`util/chain.c`); `upatch list --json` reproduces it, which is what makes an exported inventory checkable.
- The vendor reproducer for CVE-2026-31431 writes `crypto.af_alg_restrict=0` and does not put it back: wrap it and restore the value.
- ES|QL `DATE_FORMAT` and Lens table dates follow the browser's timezone: store calendar dates (KEV due dates) as `keyword`, or they show a day early. `LAST(field, @timestamp)` works on `match_only_text` and multi-valued fields.
- NVD lists the same kernel range once per CPE configuration (`7.0.0` to `7.0.1` six times); dedupe before counting ranges.
- Nested KVM on Lima (vz, M4 Pro) boots a guest kernel but its userspace spins; software emulation works (`scripts/qemu-tcg-wrap.sh`).
- Shirudo skips maps whose name starts with `obs_i_` when exporting; any other task-storage map makes `upatch map --all` fail with
  `Operation not supported` and aborts the whole export cycle.
- Variable indexing of a stack array compiles to `base | idx`, which the verifier rejects; select with a fully unrolled loop.
- `tp_btf` cannot call `bpf_d_path`; a sleepable `lsm.s/bprm_check_security` program can, and hands the path over in task storage.
- The test bundle's signed config names its own endpoint (`https://10.0.2.2:14319`) and CA (`/etc/shirudo/otel/ca.pem`); environment
  variables to `make vm` do not override them.
- `string.gsub` and friends are not available in a decoder; build nothing in Lua that needs them.
- **Alerts point at their source events by index.** Deleting a data stream orphans every open alert on it, and Session View then returns 404 for them. Close alerts first, wait a
  rule interval (rules run asynchronously), close again, then delete (`verify.py cleanup`, `replay.py --clean`); `verify.py orphans` finds the rest.
- A package's dashboards may not carry saved-object references and must carry a dashboard filter (`elastic-package lint`: SVR00002, SVR00004); a markdown header panel
  becomes the description. `Last` and `First` are reserved words in ES|QL.
