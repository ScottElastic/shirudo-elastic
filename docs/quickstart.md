# Quickstart: try it without a Shirudo host

About 15 minutes. You will install the integration into an Elastic deployment, feed it **synthetic Shirudo telemetry through the real collector and ingest
pipelines**, and watch rules fire and the dashboards fill. No Shirudo target, VM or BPF signing keys are needed. (To use a real target afterwards, see
[connect-target.md](connect-target.md).)

## What you need

| | |
|---|---|
| Elastic Stack | **9.6** with the Security solution: Elastic Cloud or self-managed. The package declares Kibana `^9.6.0`; 9.6.0 is the version it was tested on. |
| Access | Kibana URL, Elasticsearch URL and an API key that may install Fleet integrations, create detection rules and write to `logs-shirudo.*`. On a lab deployment an API key made for a superuser is the simplest. Create one in *Stack Management → API keys* and use the **encoded** value. |
| Your machine | Python 3.10 or newer (the scripts use only the standard library), `curl`, `tar`, macOS or Linux. Developed on Python 3.14. |

Use a lab or trial deployment. The scripts create a Kibana space called `shirudo` and touch only that space and objects named `shirudo-*` / `shi-*`, but they do
install a Fleet package cluster-wide.

## 1. Get the code and the two helper tools

```bash
git clone https://github.com/ScottElastic/shirudo-elastic.git
cd shirudo-elastic/scripts
./setup-tools.sh          # elastic-package (builds the package) and otelcol-contrib (the collector), checksum-verified, into ../tools/bin
```

The collector must be the **contrib** build of the OpenTelemetry Collector: its `unroll` processor is what turns one Shirudo map snapshot into one document per record.

## 2. Tell the scripts where your cluster is

Either environment variables:

```bash
export KIBANA_URL=https://<deployment>.kb.<region>.<provider>.elastic-cloud.com
export ES_URL=https://<deployment>.es.<region>.<provider>.elastic-cloud.com
export API_KEY=<base64 id:key>
```

or a file the scripts read in place: `cp creds.local.json.example creds.local.json` and fill it in. `creds.local.json` is git-ignored. Nothing in this repository prints or
stores a credential.

## 3. Install the integration

```bash
python3 deploy.py space package rules
```

This creates the `shirudo` space, builds the Fleet package and uploads it from that space (so its three dashboards land there), then installs and enables the 23 packaged rules.
Expected output includes `upload: 200`, `status: installed` and an install of 23 rules (`+ install 23 rules HTTP 200`).

## 4. Start a collector in the simulation namespace

```bash
python3 collector.py start --namespace sim        # listens on 127.0.0.1:4318, writes logs-shirudo.*-sim
python3 collector.py status
```

The collector reads your credentials from the same place the scripts do and passes them to its own process only. `python3 collector.py logs` shows what it is doing.

## 5. Send telemetry and trigger detections

```bash
python3 sim.py baseline          # a few minutes of healthy keepalives, backdated, so counter *rises* have something to compare with
python3 sim.py fire block        # guard counters rise: an unsigned BPF load, a protected map write, a keyring write
python3 sim.py fire imds         # a process contacts the cloud metadata service
python3 sim.py fire verdict      # the host reports itself tampered
python3 sim.py status            # alerts by rule (rules run every minute; allow one or two)
```

Other scenarios: `bpfload kernel cred ptrace write rawsock kmod overflow` (see `sim.py` for what each does). To post a whole attack session with a process tree, which is what
Session View needs, run `python3 replay.py --namespace sim`. It also asserts the stored documents against the expected ECS fields.

## 6. Look at it

In Kibana, open the **Shirudo** space:

- **Security → Alerts**: query `kibana.alert.rule.tags : "Shirudo"`. Alerts from the process-lineage rules have a terminal icon in the row: that opens **Session View**.
- **Dashboards**: *Shirudo — Host trust*, *Shirudo — Activity*, *Shirudo — CVE exposure*.
- **Discover**: switch to ES|QL mode and run `FROM logs-shirudo.*-sim | LIMIT 50`, or create a data view on `logs-shirudo.*`.
- **Security → Rules**: the 23 rules, tagged `Shirudo`. See [rules.md](rules.md) for what each one does and how to triage it.

![Host trust dashboard](img/dash-host-trust.png)

### The CVE exposure dashboard (optional)

```bash
python3 advisories.py --force        # fetch NVD, CISA KEV and EPSS data for the CVEs the shield catalogue names (public APIs)
python3 collector.py start --name sim --namespace sim --listen 127.0.0.1:4319
python3 sim_fleet.py --exposure       # (posts to port 4319) nine simulated hosts that cover every verdict, then one exposure run
```

Simulated hosts are named `shirudo-sim-*`. What the verdicts mean, and what they do not claim: [cve-exposure.md](cve-exposure.md).

## 7. Check it and clean up

```bash
python3 preflight.py                 # read-only: 13 checks, each failure names its fix
python3 verify.py cleanup --yes      # closes the simulated hosts' alerts, then deletes the sim data streams
python3 verify.py orphans            # must report 0 (an alert whose stream is gone cannot open Session View)
python3 collector.py stop
```

`cleanup` closes alerts first and deletes streams second on purpose: alerts point at their source events by index. To remove the integration itself:
`python3 install_package.py --remove` (templates, pipelines, dashboards), then delete the rules tagged `Shirudo` in Kibana.

## Troubleshooting

[troubleshooting.md](troubleshooting.md) lists symptoms, causes and fixes. The two most common: *no alerts yet* (rules run every minute and the block rules need the baseline from step 5),
and *a preflight WARN about stale data* (the simulation only writes when you tell it to).
