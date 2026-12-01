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

{{event "health"}}

**Fields**

{{fields "health"}}

### Process lineage (`process`)

One exec or exit of a process, with its parent, session leader and entry leader. This is what Kibana's Session View reads. Needs the `kernel-obs-lineage` upatch.

An example event:

{{event "process"}}

**Fields**

{{fields "process"}}

### Sandbox refusals (`block`)

One operation a sandboxed application was refused. Needs the `app-sandbox-audit` upatch.

An example event:

{{event "block"}}

**Fields**

{{fields "block"}}

### Executed programs (`exec`)

Executable identity and exec edges from `kernel-obs`.

An example event:

{{event "exec"}}

**Fields**

{{fields "exec"}}

### Network activity (`network`)

Flows, sockets, listeners and watch-list contacts from `kernel-obs`.

An example event:

{{event "network"}}

**Fields**

{{fields "network"}}

### DNS answers (`dns`)

Answered addresses mapped to names.

An example event:

{{event "dns"}}

**Fields**

{{fields "dns"}}

### Privilege transitions (`privilege`)

setuid, credential anomalies, ptrace, kernel module and kernel data loads.

An example event:

{{event "privilege"}}

**Fields**

{{fields "privilege"}}

### Sensitive file access (`file`)

Opens of credential and persistence files.

An example event:

{{event "file"}}

**Fields**

{{fields "file"}}

### Loaded upatches (`upatch`)

The upatches loaded on a host (inventory export).

An example event:

{{event "upatch"}}

**Fields**

{{fields "upatch"}}

### CVE validation runs (`validation`)

One reproducer run on a canary host. Written by the project's scripts, not the collector.

**Fields**

{{fields "validation"}}

### CVE exposure (`exposure`)

One verdict per host and CVE. Written by the project's exposure job.

**Fields**

{{fields "exposure"}}

## More

Install, connect a target, the rule reference with triage guidance, the CVE exposure model and troubleshooting: https://github.com/ScottElastic/shirudo-elastic/tree/main/docs
