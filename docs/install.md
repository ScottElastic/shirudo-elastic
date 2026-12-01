# Installing the integration

The integration is a Fleet package with **no inputs**: it ships data streams, ECS mappings, ingest pipelines, three dashboards and 23 detection rules. The data arrives
through an OpenTelemetry Collector that you run ([connect-target.md](connect-target.md)), not through an Elastic Agent policy.

| Piece | Where it lives | How it gets to your cluster |
|---|---|---|
| Package `shirudo` 0.1.0 | `package/shirudo/` | Fleet upload (below) |
| 23 detection rules | in the package as `security_rule` assets; also `rules/*.json` | installed from the package, or imported from `shirudo-rules.ndjson` |
| 3 dashboards | in the package; also `shirudo-dashboards.ndjson` | installed with the package, or imported |
| Reference collector config | `collector/` | you run it |
| Upatches for targets | `upatches/` | you build, sign and load them on a Shirudo host ([session-view.md](session-view.md)) |

Requirements: Elastic Stack 9.6 with the Security solution (the manifest says Kibana `^9.6.0`; tested on 9.6.0) and a key that may install Fleet packages and manage detection rules.

## 1. The package

**With the scripts** (builds with `elastic-package`, so run `scripts/setup-tools.sh` first):

```bash
cd scripts
python3 deploy.py space package
```

**From a release file.** Download `shirudo-0.1.0.zip` from the project's GitHub release and upload it through Fleet's API from the space you want the dashboards in:

```bash
curl -fsS -X POST "$KIBANA_URL/s/shirudo/api/fleet/epm/packages" \
  -H "Authorization: ApiKey $API_KEY" -H "kbn-xsrf: true" -H "elastic-api-version: 2023-10-31" \
  -H "Content-Type: application/zip" --data-binary @shirudo-0.1.0.zip
```

Kibana installs a package's dashboards into the space the upload is made from, so upload through `/s/<space>/` (the space has to exist). Fleet's *Integrations → Upload integration* does the same
in the UI where your Kibana offers it.

Check: `python3 preflight.py` should report the package installed with 11 index templates and 11 ingest pipelines.

## 2. The rules: pick one route

| | Package rules | Imported rules |
|---|---|---|
| Ids | `shirudo-*` | `shi-*` |
| Kind | prebuilt (immutable), listed under *Elastic rules*, upgraded when a rule's version moves | custom, editable |
| Enabled | by the script | **disabled**: review, then enable |
| Install | `python3 deploy.py rules`, or *Security → Rules → Add Elastic rules* | *Security → Rules → Import rules*, file `shirudo-rules.ndjson` |

Use one route, not both: `deploy.py rules` disables any enabled `shi-*` twin in the space, so the two would not run side by side. A UI edit of a package rule marks it *Modified*
and can conflict with a later upgrade; if you want to tune rules freely, import them instead. Exceptions and tuning guidance per rule are in [rules.md](rules.md).

## 3. The dashboards

They come with the package (shown with a *Managed* badge). Without the package, import `shirudo-dashboards.ndjson` through *Stack Management → Saved Objects → Import*.
The panels are ES|QL, so no data views are needed. The names: *Shirudo — Host trust*, *Shirudo — Activity*, *Shirudo — CVE exposure*.

## 4. Data

Nothing shows until a collector feeds the `logs-shirudo.*` data streams. For a try-out without a Shirudo host, follow [quickstart.md](quickstart.md); for a real target, [connect-target.md](connect-target.md).

## Upgrading and removing

- **Upgrade:** upload the newer package zip. Rules whose version moved appear as upgrades (`python3 deploy.py rules` applies them).
- **Remove:** `python3 install_package.py --remove` removes the package's templates, pipelines and dashboards; delete the rules tagged `Shirudo` in Kibana. Data streams and their data stay until you delete them.
  If you delete a data stream while alerts on it are open, close the alerts first, wait one rule interval and close again; otherwise Session View returns 404 for them (`python3 verify.py orphans` finds the rest).
