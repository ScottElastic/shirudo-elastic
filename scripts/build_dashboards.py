#!/usr/bin/env python3
"""
Build (and optionally deploy) the project's dashboards as saved-object NDJSON.

Every panel is a by-value Lens ES|QL panel (proven on 9.5.4 by D-AR, F-OCCR and C-DA). The dashboard time
picker scopes each panel through the layer's timeField, so leave time filters out of the ES|QL.

    python3 build_dashboards.py --check     # run every panel query via _query and verify the declared columns
    python3 build_dashboards.py             # write dashboards/*.ndjson
    python3 build_dashboards.py --deploy    # write + import into the project space (overwrite)

Union-type fields across logs-* (destination.ip, event.action) need EVAL x = TO_STRING(field) first.
"""
from __future__ import annotations

import argparse
import json
import sys

import demolib as L

OUT = L.ROOT / "dashboards"
TAGGED = f'MV_CONTAINS(kibana.alert.rule.tags, "{L.TAG}")'


# ── Lens panel helpers (by value, textBased / ES|QL) ────────────────────────
def lens(pid, grid, title, vis_type, esql, cols, vis, time_field="@timestamp"):
    layer = vis.get("layerId") or vis.get("layers", [{}])[0].get("layerId")
    tf = {"timeField": time_field} if time_field else {}
    return {
        "type": "lens", "panelIndex": pid,
        "gridData": {"x": grid[0], "y": grid[1], "w": grid[2], "h": grid[3], "i": pid},
        "embeddableConfig": {
            "attributes": {
                "title": title, "visualizationType": vis_type, "type": "lens", "references": [],
                "state": {
                    "visualization": vis,
                    "datasourceStates": {"textBased": {"layers": {layer: {
                        "query": {"esql": esql}, **tf,
                        "columns": [{"columnId": c, "fieldName": f, "meta": {"type": t}} for c, f, t in cols]}}}},
                    "query": {"query": "", "language": "kuery"}, "filters": []}},
            "enhancements": {"dynamicActions": {"events": []}}, "hidePanelTitles": False},
        "_check": {"esql": esql, "cols": cols}}


def metric(pid, grid, label, esql, subtitle=""):
    """KPI tile: the query names its single column METRIC; the tile shows `label` and the subtitle."""
    p = lens(pid, grid, f"{label}{' · ' + subtitle if subtitle else ''}", "lnsMetric",
             esql.replace("METRIC", f"`{label}`"), [("c1", label, "number")],
             {"layerId": "lm", "layerType": "data", "metricAccessor": "c1", "subtitle": subtitle})
    p["embeddableConfig"]["hidePanelTitles"] = True
    return p


def xy(pid, grid, title, esql, x, ys, split=None, series="bar_stacked", legend="right", labels="hide",
       x_title=None, y_title=None):
    """x = (column, type); ys = [numeric columns]; split = optional breakdown column."""
    cols = [("c0", x[0], x[1])] + [(f"c{i + 1}", y, "number") for i, y in enumerate(ys)]
    layer = {"layerId": "lx", "layerType": "data", "seriesType": series, "xAccessor": "c0",
             "accessors": [f"c{i + 1}" for i in range(len(ys))]}
    if split:
        cols.append(("cs", split, "string"))
        layer["splitAccessor"] = "cs"
    vis = {"preferredSeriesType": series,
           "legend": {"isVisible": legend != "none", "position": legend if legend != "none" else "right"},
           "valueLabels": labels, "fittingFunction": "None", "layers": [layer]}
    if x_title:
        vis["xTitle"] = x_title
    if y_title:
        vis["yTitle"] = y_title
    return lens(pid, grid, title, "lnsXY", esql, cols, vis)


def pie(pid, grid, title, esql, group, value):
    return lens(pid, grid, title, "lnsPie", esql, [("c1", group, "string"), ("c2", value, "number")],
                {"shape": "donut", "layers": [{"layerId": "lp", "layerType": "data", "primaryGroups": ["c1"],
                                               "metrics": ["c2"], "categoryDisplay": "default", "legendDisplay": "show",
                                               "numberDisplay": "value", "nestedLegend": False, "truncateLegend": False}]})


def table(pid, grid, title, esql, cols, time_field="@timestamp", widths=None, lines=None):
    """cols = [(column, type), ...] in query order. widths = {column: px}; lines = wrap long cells over that many lines."""
    widths = widths or {}
    cols = [(f"c{i}", f, t) for i, (f, t) in enumerate(cols)]
    vis = {"layerId": "lt", "layerType": "data",
           "columns": [({"columnId": c, "width": widths[f]} if f in widths else {"columnId": c}) for c, f, _ in cols]}
    if lines:
        vis.update({"rowHeight": "custom", "rowHeightLines": lines})
    return lens(pid, grid, title, "lnsDatatable", esql, cols, vis, time_field)


def header_vis(vid, title, md):
    """Markdown header as a by-reference visualization (shown full width at the top)."""
    return {"type": "visualization", "id": vid,
            "attributes": {"title": title, "description": "",
                           "visState": json.dumps({"title": title, "type": "markdown", "aggs": [],
                                                   "params": {"markdown": md, "fontSize": 12, "openLinksInNewTab": False}}),
                           "uiStateJSON": "{}",
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                                     "filter": []})}},
            "references": [], "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0"}


def header_panel(h):
    return {"type": "visualization", "panelIndex": "hdr", "gridData": {"x": 0, "y": 0, "w": 48, "h": h, "i": "hdr"},
            "embeddableConfig": {"hidePanelTitles": True, "enhancements": {}}, "panelRefName": "panel_hdr"}


def dashboard(did, title, desc, panels, hdr_id, time_from, time_to="now"):
    # Keep the migration versions: import returns 500 without them.
    clean = [{k: v for k, v in p.items() if k != "_check"} for p in panels]
    return {"type": "dashboard", "id": did,
            "attributes": {"title": title, "description": desc, "panelsJSON": json.dumps(clean),
                           "timeRestore": True, "timeFrom": time_from, "timeTo": time_to,
                           "refreshInterval": {"pause": False, "value": 60000},
                           "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "syncCursor": True,
                                                      "syncTooltips": False, "hidePanelTitles": False}),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                                     "filter": []})}},
            "references": [{"id": hdr_id, "name": "hdr:panel_hdr", "type": "visualization"}],
            "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "10.3.0"}


# ── Dashboards ───────────────────────────────────────────────────────────────
# Each builder returns (saved objects, panels). Example: an alert scorecard for the project tag.

def scorecard():
    did, hdr = f"{L.PREFIX}-scorecard", f"{L.PREFIX}-scorecard-hdr"
    src = f"FROM {L.ALERTS_INDEX} | WHERE {TAGGED}"
    panels = [
        header_panel(4),
        metric("m1", (0, 4, 12, 6), "Alerts", f"{src} | STATS METRIC = COUNT(*)"),
        metric("m2", (12, 4, 12, 6), "Rules fired", f"{src} | STATS METRIC = COUNT_DISTINCT(kibana.alert.rule.name)"),
        metric("m3", (24, 4, 12, 6), "Hosts", f"{src} | STATS METRIC = COUNT_DISTINCT(host.name)"),
        metric("m4", (36, 4, 12, 6), "Open", f'{src} AND kibana.alert.workflow_status == "open" | STATS METRIC = COUNT(*)'),
        xy("t1", (0, 10, 48, 12), "Alerts over time by severity",
           f"{src} | STATS Alerts = COUNT(*) BY Time = BUCKET(@timestamp, 30 minutes), Severity = kibana.alert.severity",
           ("Time", "date"), ["Alerts"], split="Severity"),
        table("r1", (0, 22, 48, 14), "Alerts by rule",
              f"{src} | STATS Alerts = COUNT(*), Earliest = MIN(@timestamp), Latest = MAX(@timestamp) "
              f"BY Rule = kibana.alert.rule.name | SORT Alerts DESC",      # first/last are reserved in ES|QL
              [("Rule", "string"), ("Alerts", "number"), ("Earliest", "date"), ("Latest", "date")]),
    ]
    md = f"## {L.PROJECT.get('title', L.PREFIX)} — detection scorecard\nAlerts from rules tagged **{L.TAG}**. Starts empty by design."
    return [header_vis(hdr, f"{L.PREFIX} scorecard header", md),
            dashboard(did, f"{L.PREFIX.upper()} — Detection scorecard", "", panels, hdr, "now-24h")], panels


def hosts():
    did, hdr = f"{L.PREFIX}-hosts", f"{L.PREFIX}-hosts-hdr"
    H = "FROM logs-shirudo.health-*"
    panels = [
        header_panel(4),
        metric("m1", (0, 4, 12, 6), "Hosts reporting", f"{H} | STATS METRIC = COUNT_DISTINCT(host.name)"),
        metric("m2", (12, 4, 12, 6), "Hosts not ok", f'{H} | STATS v = LAST(shirudo.health.verdict, @timestamp) BY host.name | WHERE v != "ok" | STATS METRIC = COUNT(*)'),
        metric("m3", (24, 4, 12, 6), "Guard refusals", f"{H} | STATS t = MAX(shirudo.tamper.total) BY host.name, host.boot.id | STATS METRIC = SUM(t)",
               "cumulative this boot"),
        metric("m4", (36, 4, 12, 6), "Kernel changes blocked", f"{H} | STATS t = MAX(shirudo.integrity.total) BY host.name, host.boot.id | STATS METRIC = SUM(t)",
               "cumulative this boot"),
        table("h1", (0, 10, 30, 14), "Hosts: last verdict, refusals, last seen",
              f"{H} | STATS Verdict = LAST(shirudo.health.verdict, @timestamp), Refusals = MAX(shirudo.tamper.total), "
              f"Kernel_blocks = MAX(shirudo.integrity.total), Last_seen = MAX(@timestamp), Kernel = LAST(host.os.kernel, @timestamp) "
              f"BY Host = host.name | SORT Last_seen DESC",
              [("Host", "string"), ("Verdict", "string"), ("Refusals", "number"), ("Kernel_blocks", "number"), ("Last_seen", "date"), ("Kernel", "string")]),
        pie("p1", (30, 10, 18, 14), "Keepalive verdicts", f"{H} | STATS n = COUNT(*) BY verdict = shirudo.health.verdict", "verdict", "n"),
        table("c1", (0, 24, 48, 10), "Conditions per host (latest)",
              f"{H} | STATS LSM = LAST(shirudo.health.condition.lsm_attached, @timestamp), Keyring = LAST(shirudo.health.condition.keyring_sealed, @timestamp), "
              f"Chain = LAST(shirudo.health.condition.chain_intact, @timestamp), Upatches = LAST(shirudo.health.condition.upatches_measured, @timestamp), "
              f"TPM = LAST(shirudo.health.condition.tpm_measured, @timestamp), Config = LAST(shirudo.health.condition.config_active, @timestamp), "
              f"XDP = LAST(shirudo.health.condition.xdp_covered, @timestamp) BY Host = host.name",
              [("Host", "string"), ("LSM", "string"), ("Keyring", "string"), ("Chain", "string"), ("Upatches", "string"), ("TPM", "string"),
               ("Config", "string"), ("XDP", "string")]),
        xy("t1", (0, 34, 48, 12), "Guard refusals over time (cumulative per boot)",
           f"{H} | STATS Refusals = MAX(shirudo.tamper.total) BY Time = BUCKET(@timestamp, 5 minutes), Host = host.name",
           ("Time", "date"), ["Refusals"], split="Host", series="line"),
    ]
    md = ("## Shirudo · host trust\nWhat each host's own keepalive says: verdict, the seven conditions, and how many times the guards refused "
          "something. Telemetry is the host's account of itself: confirm anything alarming with `shirudo attest`.")
    return [header_vis(hdr, "Shirudo hosts header", md), dashboard(did, "SHI — Host trust", "Shirudo keepalive health and guard refusals", panels, hdr, "now-24h")], panels


def activity():
    did, hdr = f"{L.PREFIX}-activity", f"{L.PREFIX}-activity-hdr"
    A = f"FROM {L.ALERTS_INDEX} | WHERE {TAGGED}"
    panels = [
        header_panel(4),
        metric("m1", (0, 4, 12, 6), "Processes started", "FROM logs-shirudo.process-* | WHERE event.action == \"exec\" | STATS METRIC = COUNT(*)"),
        metric("m2", (12, 4, 12, 6), "Watch-list hits", "FROM logs-shirudo.network-* | WHERE shirudo.watch.matched == true | STATS METRIC = COUNT(*)"),
        metric("m3", (24, 4, 12, 6), "Sensitive file writes", "FROM logs-shirudo.file-* | WHERE shirudo.file.mode IN (\"w\", \"rw\") | STATS METRIC = COUNT(*)"),
        metric("m4", (36, 4, 12, 6), "Records lost", "FROM logs-shirudo.* | STATS METRIC = SUM(shirudo.interval.overflow)", "table overflow"),
        xy("t1", (0, 10, 24, 12), "Processes started by entry type",
           "FROM logs-shirudo.process-* | WHERE event.action == \"exec\" | STATS Starts = COUNT(*) BY Time = BUCKET(@timestamp, 5 minutes), Entry = process.entry_leader.entry_meta.type",
           ("Time", "date"), ["Starts"], split="Entry"),
        table("l1", (24, 10, 24, 12), "Recent sessions: who started what",
              "FROM logs-shirudo.process-* | WHERE event.action == \"exec\" | SORT @timestamp DESC | LIMIT 25 "
              "| KEEP @timestamp, host.name, process.entry_leader.entry_meta.type, process.parent.name, process.name, process.command_line",
              [("@timestamp", "date"), ("host.name", "string"), ("process.entry_leader.entry_meta.type", "string"),
               ("process.parent.name", "string"), ("process.name", "string"), ("process.command_line", "string")]),
        table("e1", (0, 22, 24, 12), "Top executed programs",
              "FROM logs-shirudo.exec-* | STATS Execs = SUM(shirudo.record.count) BY Program = process.executable | SORT Execs DESC | LIMIT 15",
              [("Program", "string"), ("Execs", "number")]),
        xy("n1", (24, 22, 24, 12), "Egress bytes by destination",
           "FROM logs-shirudo.network-* | WHERE network.direction == \"egress\" | EVAL Destination = TO_STRING(destination.ip) "
           "| STATS Bytes = SUM(network.bytes) BY Destination | SORT Bytes DESC | LIMIT 10",
           ("Destination", "string"), ["Bytes"]),
        pie("p1", (0, 34, 16, 12), "Privilege transitions", "FROM logs-shirudo.privilege-* | STATS n = COUNT(*) BY kind = shirudo.privilege.kind", "kind", "n"),
        table("d1", (16, 34, 16, 12), "DNS: names resolved",
              "FROM logs-shirudo.dns-* | STATS Answers = SUM(shirudo.dns.answer_count) BY Name = dns.question.name | SORT Answers DESC | LIMIT 10",
              [("Name", "string"), ("Answers", "number")]),
        table("a1", (32, 34, 16, 12), "Alerts by rule", f"{A} | STATS Alerts = COUNT(*) BY Rule = kibana.alert.rule.name | SORT Alerts DESC",
              [("Rule", "string"), ("Alerts", "number")], time_field="@timestamp"),
        metric("m5", (0, 46, 12, 6), "Sandbox refusals", "FROM logs-shirudo.block-* | STATS METRIC = SUM(shirudo.record.count)", "app-sandbox"),
        table("b1", (12, 46, 36, 12), "What the sandboxes refused",
              "FROM logs-shirudo.block-* | STATS Refusals = SUM(shirudo.record.count), Last_seen = MAX(@timestamp) BY Host = host.name, Operation = shirudo.deny.operation, "
              "Process = process.name, Target = shirudo.deny.target | SORT Refusals DESC | LIMIT 12",
              [("Host", "string"), ("Operation", "string"), ("Process", "string"), ("Target", "string"), ("Refusals", "number"), ("Last_seen", "date")]),
    ]
    md = ("## Shirudo · activity\nWhat `kernel-obs` observed on the hosts: process sessions, network, privilege, DNS and sensitive files. "
          "Records are per-interval aggregates except process lineage, which is one event per exec.")
    return [header_vis(hdr, "Shirudo activity header", md), dashboard(did, "SHI — Activity", "Shirudo kernel-obs activity", panels, hdr, "now-24h")], panels


def cve():
    did, hdr = f"{L.PREFIX}-cve", f"{L.PREFIX}-cve-hdr"
    E = "FROM logs-shirudo.exposure-*"
    LATEST = (f"{E} | STATS Verdict = LAST(shirudo.exposure.verdict, @timestamp), KEV = LAST(shirudo.exposure.kev, @timestamp) "
              f"BY Host = host.name, CVE = vulnerability.id")
    UNRESOLVED = '"exposed", "shield_failing", "shield_untrusted", "unknown", "monitored_only", "impact_reduced"'
    panels = [
        header_panel(5),
        metric("m1", (0, 5, 10, 6), "Host and CVE pairs", f"{LATEST} | STATS METRIC = COUNT(*)", "latest run"),
        metric("m2", (10, 5, 10, 6), "Exposed or failing", f'{LATEST} | WHERE Verdict IN ("exposed", "shield_failing", "shield_untrusted") | STATS METRIC = COUNT(*)',
               "no working shield"),
        metric("m3", (20, 5, 10, 6), "Unknown", f'{LATEST} | WHERE Verdict == "unknown" | STATS METRIC = COUNT(*)', "not shown safe"),
        metric("m4", (30, 5, 9, 6), "KEV-listed, unresolved", f"{LATEST} | WHERE KEV == true AND Verdict IN ({UNRESOLVED}) | STATS METRIC = COUNT(*)", "known exploited"),
        metric("m5", (39, 5, 9, 6), "Refused by reproducer", f'{LATEST} | WHERE Verdict == "mitigated_verified" | STATS METRIC = COUNT(*)', "demonstrated"),
        pie("p1", (0, 11, 12, 13), "Verdicts (latest run)", f"{LATEST} | STATS n = COUNT(*) BY verdict = Verdict", "verdict", "n"),
        table("c1", (12, 11, 36, 13), "Per CVE: advisory data and where the hosts stand",
              f"{E} | STATS Verdict = LAST(shirudo.exposure.verdict, @timestamp), KEV = LAST(shirudo.exposure.kev, @timestamp), "
              f"CVSS = LAST(vulnerability.score.base, @timestamp), EPSS = LAST(shirudo.exposure.epss, @timestamp), "
              f"KEV_due = LAST(shirudo.exposure.kev_due, @timestamp) BY Host = host.name, CVE = vulnerability.id "
              f'| EVAL bad = CASE(Verdict IN ("shield_failing", "exposed", "shield_untrusted"), 1, 0), unk = CASE(Verdict == "unknown", 1, 0), '
              f'ver = CASE(Verdict == "mitigated_verified", 1, 0), mit = CASE(Verdict IN ("mitigated", "impact_reduced", "monitored_only"), 1, 0), '
              f'na = CASE(Verdict == "not_affected", 1, 0) '
              f"| STATS Hosts = COUNT(*), Exposed = SUM(bad), Unknown = SUM(unk), Mitigated = SUM(mit), Verified = SUM(ver), Not_affected = SUM(na) "
              f"BY CVE, KEV, CVSS, EPSS, KEV_due | SORT KEV DESC, Exposed DESC, Unknown DESC",
              [("CVE", "string"), ("KEV", "boolean"), ("CVSS", "number"), ("EPSS", "number"), ("KEV_due", "string"), ("Hosts", "number"),
               ("Exposed", "number"), ("Unknown", "number"), ("Mitigated", "number"), ("Verified", "number"), ("Not_affected", "number")],
              widths={"CVE": 160, "KEV": 60, "CVSS": 60, "EPSS": 70, "KEV_due": 100, "Hosts": 60, "Exposed": 75, "Unknown": 80, "Mitigated": 85, "Verified": 75, "Not_affected": 100}),
        table("w1", (0, 24, 48, 11), "Worklist: known-exploited CVEs that are not resolved",
              f"{E} | STATS Verdict = LAST(shirudo.exposure.verdict, @timestamp), Rank = LAST(shirudo.exposure.rank, @timestamp), "
              f"KEV = LAST(shirudo.exposure.kev, @timestamp), Due = LAST(shirudo.exposure.kev_due, @timestamp), "
              f"Shields_claimed = LAST(shirudo.exposure.shields_claimed, @timestamp), State = LAST(shirudo.exposure.protection_state, @timestamp), "
              f"Reason = LAST(shirudo.exposure.reason, @timestamp) BY Host = host.name, CVE = vulnerability.id "
              f"| WHERE KEV == true AND Verdict IN ({UNRESOLVED}) | SORT Rank, Host | KEEP Host, CVE, Verdict, Due, State, Shields_claimed, Reason",
              [("Host", "string"), ("CVE", "string"), ("Verdict", "string"), ("Due", "string"), ("State", "string"), ("Shields_claimed", "string"), ("Reason", "string")],
              widths={"Host": 150, "CVE": 160, "Verdict": 130, "Due": 120, "State": 110, "Shields_claimed": 250, "Reason": 560}, lines=2),
        table("x1", (0, 35, 48, 18), "Every host and CVE: verdict, evidence and the reason",
              f"{E} | STATS Verdict = LAST(shirudo.exposure.verdict, @timestamp), Rank = LAST(shirudo.exposure.rank, @timestamp), "
              f"Applicable = LAST(shirudo.exposure.applicability, @timestamp), Protection = LAST(shirudo.exposure.protection, @timestamp), "
              f"State = LAST(shirudo.exposure.protection_state, @timestamp), Evidence = LAST(shirudo.exposure.evidence, @timestamp), "
              f"Caveats = LAST(shirudo.exposure.caveats, @timestamp), Reason = LAST(shirudo.exposure.reason, @timestamp), "
              f"Kernel = LAST(host.os.kernel, @timestamp) BY Host = host.name, CVE = vulnerability.id "
              f"| SORT Rank, Host, CVE | KEEP Host, CVE, Verdict, Applicable, Protection, State, Evidence, Caveats, Kernel, Reason",
              [("Host", "string"), ("CVE", "string"), ("Verdict", "string"), ("Applicable", "string"), ("Protection", "string"), ("State", "string"),
               ("Evidence", "string"), ("Caveats", "string"), ("Kernel", "string"), ("Reason", "string")],
              widths={"Host": 150, "CVE": 160, "Verdict": 130, "Applicable": 100, "Protection": 90, "State": 100, "Evidence": 80, "Caveats": 190, "Kernel": 100, "Reason": 560}, lines=2),
        table("v1", (0, 53, 28, 12), "Reproducer runs on canary hosts",
              "FROM logs-shirudo.validation-* | SORT @timestamp DESC | LIMIT 20 | RENAME host.name AS Host, vulnerability.id AS CVE, shirudo.validation.result AS Result, "
              "shirudo.validation.expected AS Expected, shirudo.validation.shield_state AS Shield, shirudo.validation.shields_loaded AS Loaded "
              "| KEEP @timestamp, Host, CVE, Result, Expected, Shield, Loaded",
              [("@timestamp", "date"), ("Host", "string"), ("CVE", "string"), ("Result", "string"), ("Expected", "string"), ("Shield", "string"), ("Loaded", "string")],
              widths={"@timestamp": 235, "Host": 150, "CVE": 150, "Result": 90, "Expected": 90, "Shield": 70, "Loaded": 330}),
        xy("t1", (28, 53, 20, 12), "Host and CVE pairs by verdict, per 30 minutes",
           f"{E} | EVAL Pair = CONCAT(host.name, \"|\", vulnerability.id) "
           f"| STATS Pairs = COUNT_DISTINCT(Pair) BY Time = BUCKET(@timestamp, 30 minutes), Verdict = shirudo.exposure.verdict",
           ("Time", "date"), ["Pairs"], split="Verdict"),
        table("f1", (0, 65, 48, 10), "Can the data be trusted: freshness per host",
              f"{E} | STATS Last_run = MAX(@timestamp), Keepalive_age_s = LAST(shirudo.exposure.health.age_s, @timestamp), "
              f"Shirudo_verdict = LAST(shirudo.exposure.health.verdict, @timestamp), Inventory_age_s = LAST(shirudo.exposure.inventory.age_s, @timestamp), "
              f"Inventory_verified = LAST(shirudo.exposure.inventory.verified, @timestamp), Advisories_fetched = LAST(shirudo.exposure.advisory_fetched, @timestamp), "
              f"Trust = LAST(shirudo.exposure.trust, @timestamp) BY Host = host.name | SORT Host",
              [("Host", "string"), ("Last_run", "date"), ("Keepalive_age_s", "number"), ("Shirudo_verdict", "string"), ("Inventory_age_s", "number"),
               ("Inventory_verified", "boolean"), ("Advisories_fetched", "string"), ("Trust", "string")],
              widths={"Host": 160, "Last_run": 245, "Keepalive_age_s": 130, "Shirudo_verdict": 130, "Inventory_age_s": 130, "Inventory_verified": 150, "Advisories_fetched": 245, "Trust": 110}),
    ]
    md = ("## Shirudo · CVE exposure\nAdvisory data (NVD, CISA KEV, EPSS) joined with what each host reports it has loaded and what a reproducer showed. "
          "**This page never says a host is safe.** Shielded is not patched; a detector only counts attempts; silence from a blocker proves nothing; "
          "everything a host says about itself is self-reported until the TPM quote is verified. Hosts named `shirudo-sim-*` are simulated.")
    return [header_vis(hdr, "Shirudo CVE exposure header", md),
            dashboard(did, "SHI — CVE exposure", "CVE exposure and shield validation", panels, hdr, "now-24h")], panels


BUILDERS = {f"{L.PREFIX}-hosts.ndjson": hosts, f"{L.PREFIX}-activity.ndjson": activity, f"{L.PREFIX}-scorecard.ndjson": scorecard, f"{L.PREFIX}-cve.ndjson": cve}


def write_package(built) -> None:
    """One JSON file per saved object under package/shirudo/kibana/{dashboard,visualization}/, ids renamed shi-* -> shirudo-*
    (a package asset's id must start with the package name and equal its file name)."""
    base = L.ROOT / "package" / "shirudo" / "kibana"
    ren = lambda i: "shirudo-" + i[len(L.PREFIX) + 1:] if i.startswith(L.PREFIX + "-") else i  # noqa: E731
    n = 0
    for name, (objs, _) in built.items():
        if "scorecard" in name:      # the alert scorecard reads the space's alert index: not portable across spaces
            continue
        hdr_md = next((json.loads(o["attributes"]["visState"])["params"]["markdown"] for o in objs if o["type"] == "visualization"), "")
        for o in objs:
            if o["type"] == "visualization":      # package dashboards may not carry references: the header text becomes the description
                continue
            o = json.loads(json.dumps(o))
            o["id"] = ren(o["id"])
            a = o["attributes"]
            panels = [p for p in json.loads(a["panelsJSON"]) if p.get("panelIndex") != "hdr"]
            for p in panels:
                p["gridData"]["y"] = max(0, p["gridData"]["y"] - 4)
            a["panelsJSON"] = json.dumps(panels)
            a["title"] = a["title"].replace("SHI —", "Shirudo —")
            a["description"] = " ".join(x.lstrip("# ").strip() for x in hdr_md.splitlines() if x.strip())
            o["references"] = []
            ssj = json.loads(a["kibanaSavedObjectMeta"]["searchSourceJSON"])
            ssj["filter"] = [{"meta": {"alias": None, "disabled": False, "negate": False, "key": "event.module", "type": "phrase",
                                       "params": {"query": "shirudo"}}, "query": {"match_phrase": {"event.module": "shirudo"}},
                              "$state": {"store": "appState"}}]
            a["kibanaSavedObjectMeta"]["searchSourceJSON"] = json.dumps(ssj)
            d = base / o["type"]
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{o['id']}.json").write_text(json.dumps(o, indent=2) + "\n")
            n += 1
    print(f"wrote {n} saved objects under {base}")


def check(panels) -> int:
    bad = 0
    for pnl in panels:
        chk = pnl.get("_check")
        if not chk:
            continue
        st, d = L.es("POST", "/_query?format=json", {"query": chk["esql"]})
        title = pnl["embeddableConfig"]["attributes"]["title"]
        if st != 200:
            bad += 1
            print(f"  ❌ {pnl['panelIndex']:3s} {title[:60]:60} HTTP {st} {json.dumps(d)[:200]}")
            continue
        have = {c["name"] for c in d["columns"]}
        missing = [f for _, f, _ in chk["cols"] if f not in have]
        bad += bool(missing)
        print(f"  {'❌' if missing else '✅'} {pnl['panelIndex']:3s} {title[:58]:58} rows={len(d['values']):3d} "
              f"{'missing=' + str(missing) if missing else ''}")
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--deploy", action="store_true")
    ap.add_argument("--package", action="store_true", help="write the dashboards as Fleet package assets under package/shirudo/kibana/")
    a = ap.parse_args()
    built = {name: fn() for name, fn in BUILDERS.items()}
    if a.check:
        bad = 0
        for name, (_, panels) in built.items():
            print(name)
            bad += check(panels)
        sys.exit(1 if bad else 0)
    if a.package:
        write_package(built)
        return
    OUT.mkdir(exist_ok=True)
    for name, (objs, _) in built.items():
        if ("hosts" in name or "activity" in name or "cve" in name) and not a.package:
            continue          # these two ship inside the Fleet package (--package); only the alert scorecard is deployed by script
        p = OUT / name
        p.write_text("".join(json.dumps(x) + "\n" for x in objs))
        print("wrote", p, f"({len(objs)} objects)")
        if a.deploy:
            d = L.so_import(p)
            print(f"  imported {d.get('successCount')} objects")


if __name__ == "__main__":
    main()
