# Architecture

## What Shirudo gives you, and what it doesn't

Shirudo is agentless. A target pushes two kinds of OTLP/HTTP JSON record on a timer, over TLS 1.3 with a post-quantum key exchange:

- a **keepalive** every ~60 s: a TPM-quoted status body with the verdict, seven conditions, 43 *tamper* counters (every time one of
  Shirudo's guards refused something) and 22 *integrity* counters (refused changes to the running kernel);
- **map snapshots** every ~5 s from the `kernel-obs` upatch: exec, net, socket, listen, watch, dns, priv and file tables. They are
  **per-interval aggregates**, not events.

Three consequences shaped this project:

1. **There is no ECS in Shirudo's output and one record carries many events**, so a pipeline alone cannot map it. A collector has to
   fan each snapshot out into one document per record first (`unroll`, contrib only).
2. **Session View needs a process tree** (parent, session, entry leader, `fork|exec|end`). `kernel-obs` has none of that. This
   project adds it: `upatches/kernel-obs-lineage/`, a fork of `kernel-obs` with one more table.
3. **Shirudo's own enforcement leaves no trail.** `app-sandbox` and the CVE blockers return `-EACCES` and emit nothing. Two sources fill that:
   the guards' refusal counters (`shi-guard-refusals-rose`), and `upatches/app-sandbox-audit/`, a fork of `app-sandbox` that records every refusal
   (the enforcement code is unchanged) and exports it through a `deny` map (`shi-sandbox-denied`). The CVE blockers still emit nothing.

## Data flow

```
 Shirudo target                         collector (otelcol-contrib)                       Elastic 9.6
 ───────────────                        ───────────────────────────                       ───────────
 shirudo status --otel   ──┐            route by event name                               logs-shirudo.health-*   ─┐
   (keepalive, TPM-quoted) │            keepalive: keep body byte-exact in event.original  logs-shirudo.process-*  │
 shirudo upatch map --all ─┴─ OTLP ───►  snapshot: records[] ──unroll──► 1 doc / record ─► logs-shirudo.exec-*      ├─ package
   kernel-obs-lineage:                  set data_stream.dataset by map name               logs-shirudo.network-*   │  ingest
     exec net socket listen watch dns   ES exporter, bodymap mapping                      logs-shirudo.dns-*       │  pipelines
     priv file proc                                                                       logs-shirudo.privilege-* │  → ECS
   app-sandbox-audit: deny                                                                logs-shirudo.block-*     │
                                                                                          logs-shirudo.file-*     ─┘
                                                                                             │
                                                                       23 rules · 3 dashboards · Session View
```

`collector/shirudo-contrib.yaml` is the reference collector config. How to run it: [connect-target.md](connect-target.md). **It needs the contrib distribution**: Elastic Agent's built-in
collector (EDOT, checked 2026-11) has the OTLP receiver, `transform` and the Elasticsearch exporter but not `unroll`, so a
Fleet-managed receiver cannot do the fan-out today.

## Data streams

Every stream is `logs-shirudo.<dataset>-<namespace>` (namespace `default` unless the collector sets another). The package ships a mapping, ECS fields and an ingest pipeline for each.

| Dataset | Written by | One document is | Look at |
|---|---|---|---|
| `health` | collector, from the keepalive (`shirudo status --otel`) | one TPM-quoted status report: verdict, seven conditions, 43 tamper and 22 integrity counters, the body kept byte-exact in `event.original` | `shirudo.health.*`, `host.boot.id` |
| `process` | collector, from `kernel-obs-lineage` `proc` | one exec or exit with parent, session leader, group leader and entry leader (`event.action` of `exec`, `end`) | `process.entity_id`, `process.entry_leader.*` |
| `block` | collector, from `app-sandbox-audit` `deny` | one operation a sandboxed application was refused (`event.outcome: failure`) | `shirudo.deny.*` |
| `exec` | collector, from `kernel-obs` `exec` | an executable's identity and its exec edges | `process.executable`, `shirudo.exec.*` |
| `network` | collector, from `kernel-obs` `net`, `socket`, `listen`, `watch` | a flow, a socket operation, a listener or a watch-list contact | `event.action`, `destination.*`, `shirudo.watch.category` |
| `dns` | collector, from `kernel-obs` `dns` | an answered address mapped to a name | `dns.question.*`, `dns.resolved_ip` |
| `privilege` | collector, from `kernel-obs` `priv` | a privilege transition: setuid, credential anomaly, ptrace, module or kernel-data load, executable mprotect | `shirudo.privilege.kind` |
| `file` | collector, from `kernel-obs` `file` | an open of a credential or persistence file | `file.path`, `shirudo.file.mode` |
| `upatch` | collector, from the lab inventory exporter | the upatches loaded on a host | `shirudo.upatch.*` |
| `validation` | `scripts/validate_cve.py` | one reproducer run on a canary host | `shirudo.validation.*` |
| `exposure` | `scripts/exposure.py` | one verdict per host and CVE | `shirudo.exposure.*` |

The `kernel-obs` tables are **per-interval aggregates**: one OTLP record carries many events, so the collector fans each snapshot out into one document per record before the pipeline sees it.

## What the pipelines expect

Each pipeline's input is what the reference collector hands Elasticsearch (the contract is in the docstring of `scripts/gen_pipelines.py`):

| Field | Source |
|---|---|
| `host.name`, `service.version` | the OTLP resource |
| `shirudo.map.name`, `shirudo.upatch.name` | which map of which upatch |
| `shirudo.export_time_unix_nano`, `shirudo.interval.*` | the document's export time and the snapshot's interval header (used, overflow, lost, peek) |
| `shirudo.record` | one decoder record (map snapshots) or the parsed keepalive body |
| `event.original`, `shirudo.quote` | keepalive only: the exact body string the TPM quote covers, and the quote |

The output is ECS plus `shirudo.*` (field lists: `package/shirudo/data_stream/*/fields/`; a rendered sample of each stream is in the package's documentation). `shirudo.record` is removed.
If you feed the streams with something other than this collector, it has to produce the same shape.

## Namespaces and isolation

Synthetic data goes to the `sim` namespace (and `test` for the replay test), never `default`, so a demo never mixes with real hosts, and `verify.py cleanup` can delete exactly those streams.
Before adding a stream to a shared cluster, check that no other space's enabled rule reads `logs-shirudo.*`: `preflight.py` has a check for it.
