# Contributing

This is a personal community project, maintained in spare time and **not supported by Elastic**. Issues and pull requests are welcome; expect replies when there is time.

- **Open an issue first** for anything bigger than a fix: a new rule, a data stream, a change to a pipeline's output fields. The fields and rule ids are an interface that dashboards and
  alerts depend on.
- **Generated files are not edited by hand.** `package/shirudo/` boilerplate, the ingest pipelines, `rules/`, the `security_rule` assets and `docs/rules.md` come from `scripts/gen_*.py`. Change the
  generator, run it, commit both. CI fails when they differ. [docs/development.md](docs/development.md) has the list and the test commands.
- **Tests:** `python3 tests/exposure_test.py` for verdict logic and, for pipeline changes, `python3 scripts/test_pipelines.py` against any Elasticsearch (it only uses `_simulate`).
  A new rule should run its query on a cluster (`python3 scripts/gen_rules.py --check`) and say, in its triage note, how to tell a true alert from a false one.
- **Claims need evidence.** The documentation separates what was measured on a real target from what is simulated or assumed. Keep that line: say how you checked, and where you could not, say so.
- **No secrets, hostnames or customer data**, in code, docs or screenshots. Crop the Kibana header from screenshots.
- **AI-assisted contributions are fine**, as they are upstream: you are responsible for what you submit. This project itself was built with AI assistance (see the README).
- **Licence.** Contributions are under Apache-2.0, except files under `upatches/`, which keep the upstream Shirudo terms (see `NOTICE`). Sign off your commits (`git commit -s`).

Changes that belong in Shirudo itself (the BPF programs' behaviour, the `kernel-obs` tables) are better proposed to [shirudo-dev/shirudo](https://github.com/shirudo-dev/shirudo), which has its
own contribution rules (a human sign-off under the DCO).
