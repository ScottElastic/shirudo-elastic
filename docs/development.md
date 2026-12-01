# Development

## Layout

| Path | What |
|---|---|
| `package/shirudo/` | the Fleet package: data streams (fields, ingest pipelines, a sample event each), three dashboards, 23 rule assets, icon and screenshots, documentation template |
| `rules/` | the same rules as detection-engine API bodies (`shi-*`), and `versions.json`, which bumps a rule's package version when its content changes |
| `dashboards/` | the optional *SHI — Detection scorecard* (a legacy saved-object dashboard built by `scripts/build_dashboards.py`) |
| `collector/` | the reference OpenTelemetry Collector configuration and its TLS overlay |
| `upatches/` | the forks and copies of Shirudo upatches, each with its provenance in a README |
| `scripts/` | generators, deployment, simulation, tests (below) |
| `tests/` | pure tests that need no cluster |
| `docs/` | this documentation; `img/` holds the screenshots |

The pipelines, rules and package boilerplate are **generated**: edit `scripts/gen_pipelines.py`, `gen_rules.py` and `gen_package.py`, not their output. CI fails if the generated files differ from a fresh run.

## Setup

```bash
git clone https://github.com/ScottElastic/shirudo-elastic.git && cd shirudo-elastic
scripts/setup-tools.sh                 # elastic-package and otelcol-contrib into tools/bin (git-ignored)
pip install pyyaml                     # only for the pipeline tests
```

Cluster credentials: environment variables, or `scripts/creds.local.json` (see `creds.local.json.example`), or a `creds_file` pointer in a git-ignored `project.local.json`. Settings (space `shirudo`,
prefix `shi`, tag `Shirudo`) are in `project.json`.

The upatches build against Shirudo's source: clone it next to the project, at the commit the forks are based on, and never modify it:

```bash
git clone https://github.com/shirudo-dev/shirudo.git shirudo-src && git -C shirudo-src checkout 4973f9b941016c0088b98183a5384d54ab7ba37c
```

## Scripts

| Script | What |
|---|---|
| `gen_package.py`, `gen_pipelines.py`, `gen_rules.py` | generate the package fields, ECS pipelines, and the rules (both `rules/*.json` and the versioned `security_rule` assets; `rules/versions.json` bumps a rule's version when its content changes) |
| `shirudo_fixtures.py` | Shirudo data as the wire carries it, from the documented formats and the Lua decoders |
| `test_pipelines.py`, `replay.py`, `sim.py` | pipeline tests, end-to-end replay, attack simulation |
| `install_package.py` | build with `elastic-package`, upload through Fleet |
| `build_lineage.sh` | compile and sign `kernel-obs-lineage` inside the Lima VM |
| `qemu-tcg-wrap.sh`, `tcp_proxy.py` | software-emulation QEMU wrapper (nested KVM hangs guest userspace in Lima on this Mac); forwarder from the VM's loopback to the collector |
| `target.sh`, `load_lineage.sh`, `scenario_target.sh` | run a snippet on the target; replace the lineage upatch (signed unload, then load); an intruder's first minutes |
| `sv_shot.mjs`, `shot.mjs` | open an alert's Session View, or any Kibana path, with system Chrome and screenshot it (API key as header, never printed) |
| `build_pkg.sh`, `load_pkg.sh`, `scenario_sandbox.sh` | build/sign any package under `upatches/` in the VM; replace it on the target; the sandboxed-application scenario |
| `advisories.py`, `exposure.py`, `validate_cve.py`, `sim_fleet.py`, `jobs.sh` | CVE advisory cache; the exposure job (`assess()` is pure); reproducer runner with canary guard; simulated fleet; background loops |
| `inventory_export.sh`, `inventory_install.sh`, `data/shields.json`, `data/canary.json` | lab inventory exporter and its installer; the shield catalogue (what each upatch claims to cover); the canary allowlist |
| `../tests/exposure_test.py` | the verdict logic, one case per verdict |
| `../tests/proc_decoder_check.py` | run the Lua decoder against mocked slots with the sandbox's restrictions and an instruction counter |

Tools live in `tools/bin` (git-ignored); `scripts/setup-tools.sh` fetches `elastic-package` 0.128 and `otelcol-contrib` 0.166.

Also: `setup-tools.sh` (the two helper binaries), `gen_pki.sh` (a lab CA and server certificate), `gen_sample_events.py` (package sample events from the test fixtures), `gen_docs_rules.py` (this
documentation's rule reference), `export_assets.py` (the importable NDJSON files), `md2html.py` (renders `docs/demo.md` and the README into one self-contained HTML page, git-ignored).

## Tests

| Test | Needs | What |
|---|---|---|
| `python3 tests/exposure_test.py` | nothing | CVE verdict logic: 133 checks over 24 table-driven cases, one per verdict and edge |
| `python3 tests/proc_decoder_check.py` | `lua` | the `proc` decoder against mocked slots with the decoder sandbox's restrictions and an instruction counter |
| `python3 scripts/gen_rules.py && git diff --exit-code` | nothing | the committed rules and package assets are what the generators produce |
| `python3 scripts/gen_docs_rules.py --check` | nothing | the rule reference is current |
| `cd package/shirudo && ../../tools/bin/elastic-package lint` | `elastic-package` | package structure and conventions |
| `python3 scripts/test_pipelines.py` | an Elasticsearch (`_simulate`, writes nothing), PyYAML | 11 ingest pipelines, 246 assertions |
| `python3 scripts/replay.py` | a cluster, Kibana and a collector | end to end, OTLP to stored ECS: 238 field assertions |
| `python3 scripts/gen_rules.py --check` | a cluster | runs every generated ES\|QL rule query |
| `python3 scripts/preflight.py` | a cluster with the package installed | read-only health check of a deployment |

CI runs everything down to `test_pipelines.py` on every push (the pipeline tests against a throwaway Elasticsearch container); the last three need a deployment and are run by hand before a release.

## Releasing

1. `python3 scripts/gen_package.py && python3 scripts/gen_rules.py && python3 scripts/gen_docs_rules.py`; rules whose content changed move to a new version by themselves.
2. Bump `version` in `scripts/gen_package.py` and add a changelog entry there and in `CHANGELOG.md`.
3. Tag `vX.Y.Z`. The release workflow builds `shirudo-X.Y.Z.zip` with `elastic-package build`, exports `shirudo-rules.ndjson` and `shirudo-dashboards.ndjson` and attaches the three files to the GitHub release.

## Building and running a real target (the lab setup)

The maintainer's lab used a Lima VM on Apple Silicon as Shirudo's operator host, with the target as a software-emulated QEMU VM (nested KVM boots a guest kernel but its userspace
spins, verified on Lima 2.3 with `vz`; `scripts/qemu-tcg-wrap.sh` rewrites the KVM-only arguments). [demo.md](demo.md) has the bring-up commands. None of it is needed to use the
integration, only to build and sign upatches and exercise them end to end.
