# Shirudo · Elastic Security integration

[![CI](https://github.com/ScottElastic/shirudo-elastic/actions/workflows/ci.yml/badge.svg)](https://github.com/ScottElastic/shirudo-elastic/actions/workflows/ci.yml)

ECS-native ingest, **Session View**, **block alerts** and **CVE exposure** for [Shirudo](https://github.com/shirudo-dev/shirudo), the BPF-based Linux security platform
([announced by OpenAI and Cisco](https://openai.com/index/introducing-shirudo/)), in Elastic Security. A Fleet package, 23 detection rules, three dashboards, a reference collector
configuration and the two upatch forks that make Session View and sandbox-refusal alerts possible.

> **Unofficial community project** by an individual. Not supported by Elastic, the Shirudo project, OpenAI or Cisco. Verified on Elastic **9.6.0**; see [what is verified and what is not](docs/limits.md).

| Host trust | Session View on an alert |
|---|---|
| ![Host trust dashboard](docs/img/dash-host-trust.png) | ![Session View](docs/img/real-3-session-view.png) |

## What you get

| | |
|---|---|
| **Fleet package** `shirudo` | 11 data streams `logs-shirudo.{health,process,block,exec,network,dns,privilege,file,upatch,validation,exposure}-<namespace>` with ECS mappings and ingest pipelines |
| **23 detection rules** | what Shirudo's guards refused, hunts on kernel observations, process-lineage rules whose alerts open in Session View, telemetry health, CVE exposure. Each has triage notes. [Rule reference](docs/rules.md) |
| **3 dashboards** | *Host trust*, *Activity*, *CVE exposure* |
| **Collector configuration** | `collector/`: fans each Shirudo snapshot out into one document per record (needs the OpenTelemetry Collector *contrib* build) |
| **Two upatch forks** | `upatches/kernel-obs-lineage` adds the process tree Session View needs; `upatches/app-sandbox-audit` records the refusals Shirudo's sandbox otherwise leaves no trace of |
| **CVE exposure model** | advisories (NVD, CISA KEV, EPSS) joined with what each host reports and with reproducer runs on canary hosts. It never says "safe" |
| **Scripts** | deploy, simulate, replay, test, preflight, cleanup |

## Start here

| I want to | Go to |
|---|---|
| See it work without a Shirudo host (about 15 minutes) | [docs/quickstart.md](docs/quickstart.md) |
| Install the package, rules and dashboards | [docs/install.md](docs/install.md) |
| Connect a real Shirudo target | [docs/connect-target.md](docs/connect-target.md) |
| Get Session View working | [docs/session-view.md](docs/session-view.md) |
| Know what each rule detects and how to triage it | [docs/rules.md](docs/rules.md) |
| Understand the CVE exposure dashboard | [docs/cve-exposure.md](docs/cve-exposure.md) |
| Understand the data model and architecture | [docs/architecture.md](docs/architecture.md) |
| Know the limits, the Elastic Defend interaction, what is verified | [docs/limits.md](docs/limits.md) |
| Fix something | [docs/troubleshooting.md](docs/troubleshooting.md) |
| Present it to someone | [docs/demo.md](docs/demo.md) |
| Change or extend it | [docs/development.md](docs/development.md), [CONTRIBUTING.md](CONTRIBUTING.md) |

## What Shirudo gives you, and what it doesn't

Shirudo is agentless. A target pushes two kinds of OTLP/HTTP JSON record on a timer, over TLS 1.3 with a post-quantum key exchange: a **keepalive** every ~60 s (a TPM-quoted status body with
the verdict, seven conditions, 43 *tamper* counters and 22 *integrity* counters) and **map snapshots** every ~5 s from the `kernel-obs` upatch (exec, net, socket, listen, watch, dns, priv and
file tables, as **per-interval aggregates**, not events). Three consequences shaped this project:

1. **There is no ECS in Shirudo's output and one record carries many events**, so a pipeline alone cannot map it. A collector fans each snapshot out into one document per record first.
2. **Session View needs a process tree** that `kernel-obs` does not record. `kernel-obs-lineage` adds it.
3. **Shirudo's own enforcement leaves no trail**: `app-sandbox` and the CVE blockers return `-EACCES` and emit nothing. The guards' refusal counters and the `app-sandbox-audit` fork fill that in
   (CVE-blocker refusals are still invisible).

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

## Requirements

- Elastic Stack **9.6** with the Security solution (the package declares Kibana `^9.6.0`).
- An OpenTelemetry Collector, **contrib** distribution (`scripts/setup-tools.sh` fetches 0.166). Elastic Agent's built-in collector has no `unroll` processor, so it cannot do the fan-out today.
- For Session View and sandbox-refusal alerts: the two forked upatches, **built and signed with your own keys** on your Shirudo hosts. The other streams work with stock Shirudo.
- To run the scripts: Python 3.10+ (standard library only; PyYAML for the pipeline tests).

## Honest status

Verified on a real Shirudo target (software-emulated VM) and a simulated fleet: ingest through the real collector and pipelines (246 pipeline assertions, 238 end-to-end field assertions), Session View in the
Kibana UI, guard-counter block alerts on real refusals, sandbox-refusal alerts, packaged dashboards and rules, CVE verdict logic (133 checks), and a reproducer that prints `SAFE` without the shield and
`BLOCKED` with it. Only one real host has reported; fleet behaviour rests on the simulation.

Not done: TPM quote verification (until then everything a host says is `self_reported`), refusal events for the CVE blockers, Elastic Agent as the receiver, a multi-host run. Telemetry is the target's own
account: root on the target can stop or forge it. Elastic Defend cannot run on a Shirudo-enforcing host. [docs/limits.md](docs/limits.md) has the numbers.

## Built with AI assistance

This project was developed with AI assistance (Claude Code, from Anthropic). I set the direction, checked the work against a live Elastic deployment and a real Shirudo target, and take
responsibility for what is published here. The documentation says how each claim was verified and what is only simulated. As with any community code, read it before you run it, especially
the scripts that touch a target or run a reproducer.

## Licence

Apache-2.0 (see [LICENSE](LICENSE)), except `upatches/`, which keep their upstream Shirudo terms (see [NOTICE](NOTICE)). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Security: [SECURITY.md](SECURITY.md).
