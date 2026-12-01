#!/usr/bin/env python3
"""Write the importable assets that release builds attach next to the Fleet package, into dist/ (git-ignored).

  dist/shirudo-rules.ndjson       the 23 detection rules as editable custom rules (ids shi-*), disabled.
                                  Kibana: Security > Rules > Import rules.
  dist/shirudo-dashboards.ndjson  the three dashboards (by-value ES|QL panels, no data views needed).
                                  Kibana: Stack Management > Saved Objects > Import.

The Fleet package carries the same rules and dashboards (the better route: managed, upgradable); these files are for clusters where
you would rather not install a package, or want rules you can edit freely. Needs no cluster.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def main() -> None:
    DIST.mkdir(exist_ok=True)
    rules = []
    for p in sorted((ROOT / "rules").glob("shi-*.json")):
        r = json.loads(p.read_text())
        r["enabled"] = False                      # import, review, then enable what you want
        rules.append(r)
    (DIST / "shirudo-rules.ndjson").write_text("".join(json.dumps(r) + "\n" for r in rules))
    dashes = [json.loads(p.read_text()) for p in sorted((ROOT / "package" / "shirudo" / "kibana" / "dashboard").glob("*.json"))]
    (DIST / "shirudo-dashboards.ndjson").write_text("".join(json.dumps(d) + "\n" for d in dashes))
    print(f"dist/shirudo-rules.ndjson ({len(rules)} rules), dist/shirudo-dashboards.ndjson ({len(dashes)} dashboards)")


if __name__ == "__main__":
    main()
