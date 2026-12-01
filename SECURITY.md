# Security

## Reporting a vulnerability in this project

Please report privately, not in a public issue: use GitHub's *Report a vulnerability* on this repository's Security tab. Include what you found, how to reproduce it and what you think the impact is.
This is a spare-time project: I will acknowledge a report when I can and aim to fix real issues promptly, but there is no SLA.

In scope: the scripts, the collector configuration, the ingest pipelines, the rules and the packaging. Out of scope: vulnerabilities in Shirudo itself (report them to
[shirudo-dev/shirudo](https://github.com/shirudo-dev/shirudo/security)), in Elastic products (Elastic's own process) or in the OpenTelemetry Collector.

## Things to know before you use it

- **Credentials.** The scripts read an Elasticsearch/Kibana API key from environment variables or from a git-ignored `scripts/creds.local.json`, and never print or store it. Give the collector its own key
  limited to `create_doc` (and `auto_configure`) on `logs-shirudo.*-*` and `metrics-shirudo.otel-*`, as described in [docs/connect-target.md](docs/connect-target.md).
- **`validate_cve.py` runs a real exploit reproducer.** It refuses any host that is not on the canary allowlist (`scripts/data/canary.json`); keep production hosts off it. See [docs/cve-exposure.md](docs/cve-exposure.md).
- **The lab PKI is for labs.** `scripts/gen_pki.sh` makes a throwaway CA. Use your own CA in production, and do not commit `pki/` (it is git-ignored).
- **Telemetry is self-reported by the target.** Root on a target can stop or forge what it sends; the rules say where to look, not what is proven.
