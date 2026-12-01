"""
demolib — stdlib-only Kibana / Elasticsearch client for an Elastic demo project.

Project settings come from ../project.json (space, prefix, tag, guide), overlaid by the git-ignored ../project.local.json
(e.g. "creds_file"). Credentials resolve from
environment variables first, then scripts/creds.local.json, then the file named by "creds_file" in project.local.json
(read in place so the key is never copied):

  KIBANA_URL, ES_URL (optional: derived from KIBANA_URL), API_KEY (base64 "id:key")
  MOCK_SERVER_URL, MOCK_API_KEY (simulated vendor API gateway, optional)
  SPACE overrides project.json "space" for one run.

Nothing here prints or writes a credential.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PROJECT = json.loads((ROOT / "project.json").read_text()) if (ROOT / "project.json").exists() else {}
if (ROOT / "project.local.json").exists():           # git-ignored per-machine overrides, e.g. {"creds_file": "~/path/creds.json"}
    PROJECT.update(json.loads((ROOT / "project.local.json").read_text()))


def _load_creds() -> dict:
    for p in (HERE / "creds.local.json", Path(os.path.expanduser(PROJECT.get("creds_file") or "~/.nonexistent"))):
        if p.exists():
            return json.loads(p.read_text())
    return {}


_creds = _load_creds()


def cfg(name: str, default: str = "") -> str:
    return os.environ.get(name) or _creds.get(name) or default


KB = cfg("KIBANA_URL").rstrip("/")
ES = cfg("ES_URL").rstrip("/") or KB.replace(".kb.", ".es.")
API_KEY = cfg("API_KEY")
SPACE = os.environ.get("SPACE") or PROJECT.get("space", "default")
PREFIX = PROJECT.get("prefix", "demo")
TAG = PROJECT.get("tag", PREFIX)
MOCK_URL = cfg("MOCK_SERVER_URL").rstrip("/")
MOCK_KEY = cfg("MOCK_API_KEY")
ALERTS_INDEX = f".alerts-security.alerts-{SPACE}"
BASE = f"{KB}/s/{SPACE}" if SPACE not in ("", "default") else KB


def _require() -> None:
    # Checked on first call, not at import, so offline commands (md2html, emit) work without credentials.
    if not (KB and API_KEY):
        sys.exit("demolib: KIBANA_URL and API_KEY are required (env vars or scripts/creds.local.json; see docs/quickstart.md)")


def _request(url: str, method: str = "GET", body=None, headers: dict | None = None,
             timeout: int = 120, raw: bool = False):
    _require()
    hdrs = {"Authorization": f"ApiKey {API_KEY}"}
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode()
        else:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        payload, status = e.read(), e.code
    if raw:
        return status, payload
    try:
        # Kibana responses can carry raw control characters.
        return status, json.loads(payload, strict=False) if payload else {}
    except json.JSONDecodeError:
        return status, {"_raw": payload[:2000].decode(errors="replace")}


def kb(method: str, path: str, body=None, space: str | None = None, headers: dict | None = None,
       timeout: int = 120, raw: bool = False, internal: bool = False):
    """Kibana API call. space=None -> project space; space='default' -> no /s/ prefix.
    internal=True adds the headers internal routes need (case templates, some saved-object routes)."""
    sp = SPACE if space is None else space
    prefix = "" if sp in ("", "default") else f"/s/{sp}"
    h = {"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"}
    if internal:
        h.update({"x-elastic-internal-origin": "Kibana", "elastic-api-version": "1"})
    if headers:
        h.update(headers)
    return _request(f"{KB}{prefix}{path}", method, body, h, timeout, raw)


def es(method: str, path: str, body=None, ndjson: bool = False, timeout: int = 120):
    h = {"Content-Type": "application/x-ndjson"} if ndjson else None
    return _request(f"{ES}{path}", method, body, h, timeout)


# ── Elasticsearch helpers ────────────────────────────────────────────────────

def esql(query: str) -> tuple[list[str], list[list]]:
    """Run ES|QL; return (column names, rows). Raises with the error body on failure."""
    st, d = es("POST", "/_query?format=json", {"query": query})
    if st != 200:
        raise RuntimeError(f"ES|QL HTTP {st}: {json.dumps(d)[:400]}")
    return [c["name"] for c in d.get("columns", [])], d.get("values", [])


def stream_fields(stream: str) -> dict:
    """data_stream.* fields for a doc going to logs-<dataset>-<namespace>. Unset constant_keyword fields
    silently break prebuilt rules that filter on data_stream.dataset. (Finished ECS docs also need
    event.dataset; raw events get it from the integration pipeline.)"""
    typ, rest = stream.split("-", 1)
    dataset, namespace = rest.rsplit("-", 1)
    return {"data_stream": {"type": typ, "dataset": dataset, "namespace": namespace}}


def bulk_create(stream: str, docs: list[dict], pipeline: str | None = None, chunk: int = 2000) -> int:
    """Append docs to a data stream (op 'create' — data streams reject 'index'). Returns docs written."""
    written = 0
    q = f"?pipeline={pipeline}" if pipeline else ""
    for i in range(0, len(docs), chunk):
        lines = []
        for doc in docs[i:i + chunk]:
            lines.append(json.dumps({"create": {"_index": stream}}))
            lines.append(json.dumps(doc))
        st, d = es("POST", f"/_bulk{q}", "\n".join(lines) + "\n", ndjson=True)
        if st != 200:
            raise RuntimeError(f"bulk {stream} HTTP {st}: {json.dumps(d)[:400]}")
        errs = [it["create"].get("error") for it in d.get("items", []) if it["create"].get("error")]
        if errs:
            raise RuntimeError(f"bulk {stream}: {len(errs)} errors, first: {json.dumps(errs[0])[:400]}")
        written += len(d.get("items", []))
    return written


def now_iso(offset_s: float = 0.0) -> str:
    return datetime.fromtimestamp(time.time() + offset_s, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ── Saved objects, rules, connectors ─────────────────────────────────────────

def so_import(ndjson_path: Path, space: str | None = None, overwrite: bool = True) -> dict:
    b = "----demolib"
    payload = (f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{ndjson_path.name}\"\r\n"
               f"Content-Type: application/ndjson\r\n\r\n").encode() + ndjson_path.read_bytes() + f"\r\n--{b}--\r\n".encode()
    st, d = kb("POST", f"/api/saved_objects/_import?overwrite={'true' if overwrite else 'false'}", payload,
               space=space, headers={"Content-Type": f"multipart/form-data; boundary={b}"})
    if st != 200 or not d.get("success"):
        raise RuntimeError(f"import {ndjson_path.name} HTTP {st}: {json.dumps(d.get('errors') or d)[:600]}")
    return d


def rules_by_tag(tag: str | None = None, space: str | None = None) -> list[dict]:
    """Every rule carrying the tag, paged to the end (a single page once hid rules on page 2)."""
    t = urllib.parse.quote(f'alert.attributes.tags:"{tag or TAG}"')
    out, page = [], 1
    while True:
        st, d = kb("GET", f"/api/detection_engine/rules/_find?per_page=100&page={page}&filter={t}", space=space)
        if st != 200:
            raise RuntimeError(f"rules _find HTTP {st}: {d}")
        out.extend(d.get("data", []))
        if len(out) >= d.get("total", 0) or not d.get("data"):
            return out
        page += 1


def connector_find(name: str | None = None, cid: str | None = None, space: str | None = None) -> dict | None:
    st, d = kb("GET", "/api/actions/connectors", space=space)
    for c in d if isinstance(d, list) else []:
        if (cid and c.get("id") == cid) or (name and c.get("name") == name):
            return c
    return None


# ── Workflows ────────────────────────────────────────────────────────────────

def wf_list(space: str | None = None) -> list[dict]:
    out, page = [], 1
    while True:
        st, d = kb("GET", f"/api/workflows?size=100&page={page}", space=space)
        if st != 200:
            raise RuntimeError(f"list workflows HTTP {st}: {d}")
        res = d.get("results", [])
        out.extend(res)
        if len(out) >= d.get("total", 0) or not res:
            return out
        page += 1


def wf_find(name: str, space: str | None = None) -> dict | None:
    return next((w for w in wf_list(space) if w.get("name") == name), None)


def wf_upsert(yaml_text: str, name: str, space: str | None = None) -> str:
    """Create the workflow, or update it in place if one with this name exists (keeps the id)."""
    existing = wf_find(name, space)
    if existing:
        st, d = kb("PUT", f"/api/workflows/workflow/{existing['id']}", {"yaml": yaml_text}, space=space)
        if st not in (200, 201):
            raise RuntimeError(f"update {name} HTTP {st}: {json.dumps(d)[:1500]}")
        return existing["id"]
    st, d = kb("POST", "/api/workflows", {"workflows": [{"yaml": yaml_text}]}, space=space)
    if st not in (200, 201) or d.get("failed"):
        raise RuntimeError(f"create {name} HTTP {st}: {json.dumps(d.get('failed') or d)[:1500]}")
    created = d.get("created") or d.get("workflows") or d.get("results") or []
    if created and created[0].get("valid") is False:
        raise RuntimeError(f"create {name}: imported but valid=false — check YAML indentation / step schema")
    if created:
        return created[0].get("id")
    found = wf_find(name, space)
    if not found:
        raise RuntimeError(f"create {name}: unexpected response {json.dumps(d)[:800]}")
    return found["id"]


def wf_run(wf_id: str, inputs: dict | None = None, space: str | None = None) -> str:
    st, d = kb("POST", f"/api/workflows/workflow/{wf_id}/run", {"inputs": inputs or {}}, space=space)
    if st not in (200, 201, 202):
        raise RuntimeError(f"run {wf_id} HTTP {st}: {json.dumps(d)[:1500]}")
    return d.get("workflowExecutionId") or d.get("executionId") or d.get("id")


def exec_get(exec_id: str, space: str | None = None) -> dict:
    st, d = kb("GET", f"/api/workflows/executions/{exec_id}", space=space)
    if st != 200:
        raise RuntimeError(f"get execution {exec_id} HTTP {st}: {d}")
    return d


TERMINAL = {"completed", "failed", "cancelled", "timed_out", "skipped"}


def exec_wait(exec_id: str, space: str | None = None, timeout: int = 600,
              stop_on: set[str] | None = None, poll: float = 3.0) -> dict:
    """Poll until terminal (or a status in stop_on, e.g. {'waiting_for_input'}) or timeout."""
    stop = TERMINAL | (stop_on or set())
    deadline = time.time() + timeout
    while True:
        e = exec_get(exec_id, space)
        if (e.get("status") or "").lower() in stop or time.time() > deadline:
            return e
        time.sleep(poll)


def exec_resume(exec_id: str, payload: dict, space: str | None = None):
    return kb("POST", f"/api/workflows/executions/{exec_id}/resume", {"input": payload}, space=space)


def print_exec(e: dict, show_output: tuple[str, ...] = (), width: int = 160) -> None:
    print(f"execution {e.get('id')} status={e.get('status')} started={e.get('startedAt')} finished={e.get('finishedAt')}")
    if e.get("error"):
        print("  ERROR:", json.dumps(e["error"])[:600])
    for s in e.get("stepExecutions") or e.get("steps") or []:
        sid = s.get("stepId") or s.get("name")
        line = f"  - {sid:<38} {s.get('status', ''):<11}"
        if s.get("error"):
            line += " err=" + json.dumps(s["error"])[:width]
        print(line)
        if sid in show_output or "*" in show_output:
            print("      output:", json.dumps(s.get("output"))[:width * 4])


# ── Deep links (shapes verified on 9.6; see reference/dashboards-and-esql.md) ──

def _enc(s: str) -> str:
    return urllib.parse.quote(s, safe="-_.!~*'()")


def _rison(s: str) -> str:
    return "'" + s.replace("!", "!!").replace("'", "!'") + "'"


def alerts_url(kql: str = "", frm: str = "now-24h", status: str = "open") -> str:
    tr = f"(from:{frm},fromStr:{frm},kind:relative,to:now,toStr:now)"
    timerange = f"(global:(linkTo:!(timeline),timerange:{tr}),timeline:(linkTo:!(global),timerange:{tr}))"
    sel = "!()" if status == "all" else f"!({status})"

    def pf(field, title, selected, hide):
        return (f"(display_settings:(hide_action_bar:!{'t' if hide else 'f'}),exclude:!f,exists_selected:!f,"
                f"field_name:{field},selected_options:{selected},title:{title})")
    filters = (f"!({pf('kibana.alert.workflow_status', 'Status', sel, True)},{pf('kibana.alert.severity', 'Severity', '!()', True)},"
               f"{pf('user.name', 'User', '!()', False)},{pf('host.name', 'Host', '!()', False)})")
    q = f"&query={_enc('(language:kuery,query:' + _rison(kql) + ')')}" if kql else ""
    return f"{BASE}/app/security/alerts?timerange={_enc(timerange)}&pageFilters={_enc(filters)}{q}"


def discover_url(esql_query: str, frm: str = "now-24h") -> str:
    g = f"(time:(from:{frm},to:now))"
    a = f"(dataSource:(type:esql),query:(esql:{_rison(esql_query)}))"
    return f"{BASE}/app/discover#/?_g={_enc(g)}&_a={_enc(a)}"


def dashboard_url(dash_id: str, kql: str = "", frm: str | None = None) -> str:
    parts = []
    if frm:
        parts.append(f"_g={_enc(f'(time:(from:{frm},to:now))')}")
    if kql:
        parts.append(f"_a={_enc('(query:(language:kuery,query:' + _rison(kql) + '))')}")
    return f"{BASE}/app/dashboards#/view/{dash_id}" + ("?" + "&".join(parts) if parts else "")


def esql_dataview_id(pattern: str, time_field: str = "@timestamp") -> str:
    """Id Kibana gives an ad-hoc ES|QL data view (used by Discover session saved objects)."""
    return hashlib.sha256(f"esql-{pattern}-{time_field}".encode()).hexdigest()
