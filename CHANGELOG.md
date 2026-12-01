# Changelog

The package version (`package/shirudo/manifest.yml`, set in `scripts/gen_package.py`) and the tag move together. Rules carry their own version, which the generator bumps when a rule's content changes.

## 0.1.0 (unreleased)

First public version. Verified on Elastic 9.6.0 against one real Shirudo target (software-emulated VM, kernel `7.4-shirudo-ci`) and a simulated fleet.

- Fleet package `shirudo`: 11 data streams (`health`, `process`, `block`, `exec`, `network`, `dns`, `privilege`, `file`, `upatch`, `validation`, `exposure`) with ECS mappings and ingest pipelines.
- 23 detection rules shipped as package `security_rule` assets, each with triage notes (and MITRE mapping where one applies); also importable as `shirudo-rules.ndjson`.
- Dashboards: *Host trust*, *Activity*, *CVE exposure* (also `shirudo-dashboards.ndjson`).
- Reference OpenTelemetry Collector (contrib) configuration and TLS overlay.
- Session View on Shirudo data through the `kernel-obs-lineage` upatch; sandbox-refusal events through `app-sandbox-audit`.
- CVE exposure model: advisories (NVD, CISA KEV, EPSS) joined with host evidence and canary reproducer runs.
- Scripts: deployment, simulation, replay and pipeline tests, preflight, cleanup, tool and PKI setup.
- Requires Kibana 9.6 (`^9.6.0`). Not yet: TPM quote verification, CVE-blocker refusal events, Elastic Agent as the receiver, a multi-host run.
