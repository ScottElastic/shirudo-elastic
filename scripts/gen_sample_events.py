#!/usr/bin/env python3
"""Write package/shirudo/data_stream/<stream>/sample_event.json from the test fixtures.

Each fixture is what the reference collector hands Elasticsearch; the package's own ingest pipeline is run on it with `_simulate`
(writes nothing), so a sample is exactly what a stored document looks like. The README template renders them with {{event "<stream>"}}.
Needs a cluster (read-only `_simulate`). The `validation` and `exposure` streams are written by the scripts in this directory, not by
the collector, and have no fixture, so they get no sample.

  python3 gen_sample_events.py            all streams that have a fixture
  python3 gen_sample_events.py network    one stream
"""
import json
import sys
from pathlib import Path

import shirudo_fixtures as F
import test_pipelines as T

PKG = Path(__file__).resolve().parent.parent / "package" / "shirudo" / "data_stream"
PICK = {"process": 0, "network": 0, "block": 0}      # index of the fixture to show (default 0)


def sample(stream: str, docs: list) -> dict:
    out = T.run(stream, [docs[PICK.get(stream, 0)]])[0]
    if "error" in out:
        raise SystemExit(f"{stream}: pipeline error {json.dumps(out['error'])[:400]}")
    src = out["doc"]["_source"]
    src.setdefault("data_stream", {"type": "logs", "dataset": f"shirudo.{stream}", "namespace": "default"})
    src.setdefault("event", {}).setdefault("dataset", f"shirudo.{stream}")
    src["event"].setdefault("module", "shirudo")
    return src


def main() -> None:
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for stream, docs in F.contract_set().items():
        if only and stream != only:
            continue
        (PKG / stream / "sample_event.json").write_text(json.dumps(sample(stream, docs), indent=2, sort_keys=True) + "\n")
        print("wrote", stream)


if __name__ == "__main__":
    main()
