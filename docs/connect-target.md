# Connecting a real Shirudo target

A Shirudo host is **agentless**: it pushes OpenTelemetry (OTLP/HTTP, JSON bodies) to a collector on a timer. This page sets up the collector, points a target at it and says what you
get. Shirudo's own reference for the target side is `Documentation/operate/run/telemetry.rst` in the [Shirudo repository](https://github.com/shirudo-dev/shirudo); where this page and
that one differ, Shirudo's wins.

```
 Shirudo target ──OTLP/HTTP JSON, TLS 1.3 + post-quantum key exchange──► collector (contrib) ──► logs-shirudo.<dataset>-<namespace> ──► package pipeline (ECS)
```

## 1. The collector

`collector/shirudo-contrib.yaml` is the reference configuration. It needs the **contrib** distribution of the OpenTelemetry Collector (`otelcol-contrib`, 0.166 tested), built with Go 1.24
or newer so that the post-quantum key exchange the targets insist on is offered. `scripts/setup-tools.sh` downloads it. Elastic Agent's own collector (EDOT) has the OTLP receiver, the
`transform` processor and the Elasticsearch exporter but not `unroll`, which the fan-out needs, so a Fleet-managed collector cannot do this job today.

Environment:

| Variable | Meaning |
|---|---|
| `ELASTICSEARCH_URL` | `https://<es-host>:443` |
| `ELASTICSEARCH_API_KEY` | an **encoded** API key that may `create_doc` on `logs-shirudo.*-*` and `metrics-shirudo.otel-*`; add `auto_configure` if the data streams do not exist yet |
| `OTLP_ENDPOINT` | listen address, default `127.0.0.1:4318` |
| `SHIRUDO_NAMESPACE` | data stream namespace, default `default` |

Create the key with the least privilege you are comfortable with, for example in Kibana's *Dev Tools*:

```json
POST /_security/api_key
{ "name": "shirudo-collector",
  "role_descriptors": { "shirudo-write": { "indices": [
    { "names": ["logs-shirudo.*-*", "metrics-shirudo.otel-*"], "privileges": ["auto_configure", "create_doc"] } ] } } }
```

Run it with TLS (targets speak nothing else unless they run with `map_export.otel_insecure`):

```bash
cd scripts
./gen_pki.sh --san IP:<collector-ip> --san DNS:<collector-name>      # lab CA + server certificate in ../pki (never overwrites an existing CA)
python3 collector.py start --namespace default --listen 0.0.0.0:4318 --tls ../pki
```

`collector.py` reads your credentials the same way the other scripts do and passes them to the collector process only. In production, run `otelcol-contrib` under your usual service
manager with `collector/shirudo-contrib.yaml` plus the TLS overlay `collector/tls.yaml` (`--config=collector/shirudo-contrib.yaml --config=collector/tls.yaml`, with `OTLP_TLS_CERT` and
`OTLP_TLS_KEY` set), and a certificate from your own CA. The certificate must name the host or address the target connects to.

## 2. The target

On the Shirudo host, the signed configuration names the collector. The relevant keys (from Shirudo's documentation):

```text
map_export.otel_endpoint = https://<collector-host>:4318
map_export.tenant_id     = <optional label, sent as the X-Tenant-ID header>
```

Build, sign and activate that configuration the way Shirudo describes. The target must **trust your CA**: put the CA certificate where Shirudo expects it (the test bundle uses
`/etc/shirudo/otel/ca.pem`). A URL with `http://` is accepted only for localhost; `map_export.otel_insecure = true` turns certificate checks off and is for labs.

What flows, and how often:

| What | Sent by | About every | Lands in |
|---|---|---|---|
| Keepalive: TPM-quoted status, verdict, seven conditions, tamper and integrity counters | `shirudo status --otel` | 60 s | `logs-shirudo.health-*` |
| Map snapshots of the `kernel-obs` upatch: exec, net, socket, listen, watch, dns, priv, file | `shirudo upatch map --all` | 5 s | `exec`, `network`, `dns`, `privilege`, `file` |
| Process lineage (fork/exec/end with parent, session and entry leader) | the `kernel-obs-lineage` upatch | 5 s | `logs-shirudo.process-*` |
| Sandbox refusals | the `app-sandbox-audit` upatch | 5 s | `logs-shirudo.block-*` |

A stock Shirudo with the stock `kernel-obs` upatch gives you health, exec, network, DNS, privilege and file data. **Session View and sandbox-refusal alerts need this project's two forked
upatches**, see [session-view.md](session-view.md). Shirudo's map-export timer drains the tables every 5 seconds even with no destination, so a target with no collector configured loses
what it observed.

## 3. Check

```bash
python3 preflight.py          # read-only
```

or in Kibana *Discover* (ES|QL): `FROM logs-shirudo.health-* | STATS seen = MAX(@timestamp) BY host.name`. A keepalive every minute per host means the whole path works. If a host never
appears: [troubleshooting.md](troubleshooting.md).

## Things to know before you rely on it

- **The telemetry is the target's own account.** Root on the target can stop it or forge it; the rules tell you where to look, not what is proven. Until TPM quote verification is built
  (not yet), everything a host says about itself is `trust: self_reported`.
- **Elastic Defend cannot run on a Shirudo-enforcing host** (it loads BPF, which Shirudo refuses); Elastic Agent without Defend can. Details and measurements: [limits.md](limits.md).
- A single OTLP record may not exceed 1 MiB (`map_export.log_record_max_bytes`); busy hosts need that raised in the signed config. [limits.md](limits.md) has the numbers.
