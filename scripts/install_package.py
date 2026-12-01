#!/usr/bin/env python3
"""Rebuild the shirudo package and (re)install it on the cluster through Fleet's upload API.

  python3 install_package.py            build + upload + list installed assets
  python3 install_package.py --space    upload from the project space so the packaged dashboards install there
  python3 install_package.py --remove   uninstall the package (its templates, pipelines and dashboards)
Touches only the `shirudo` package. Fleet installs it cluster-wide; the data streams are logs-shirudo.*-*.
"""
import subprocess
import sys
from pathlib import Path

import demolib as L

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "package" / "shirudo"
EP = ROOT / "tools" / "bin" / "elastic-package"


def version() -> str:
    for ln in (PKG_DIR / "manifest.yml").read_text().splitlines():
        if ln.startswith("version:"):
            return ln.split(":", 1)[1].strip()
    raise SystemExit("no version in manifest.yml")


def main(space=None):
    v = version()
    sp = space or ("shirudo" if "--space" in sys.argv else "default")   # Kibana assets (dashboards) install into the space the upload is made from
    if "--remove" in sys.argv:
        st, d = L.kb("DELETE", f"/api/fleet/epm/packages/shirudo/{v}", space="default", headers={"elastic-api-version": "2023-10-31"})
        print("remove:", st, str(d)[:200])
        return
    subprocess.run([str(EP), "build"], cwd=PKG_DIR, check=True, capture_output=True)
    zp = ROOT / "build" / "packages" / f"shirudo-{v}.zip"
    st, d = L.kb("POST", "/api/fleet/epm/packages?ignoreMappingUpdateErrors=false&skipDataStreamRollover=false",
                 body=zp.read_bytes(), space=sp, timeout=300,
                 headers={"Content-Type": "application/zip", "elastic-api-version": "2023-10-31"})
    print("upload:", st, "| assets:", len(d.get("items", [])) if isinstance(d, dict) else d)
    if st != 200:
        print(str(d)[:600])
        sys.exit(1)
    kinds = {}
    for it in d.get("items", []):
        kinds[it["type"]] = kinds.get(it["type"], 0) + 1
    print("asset types:", kinds)
    st, p = L.kb("GET", f"/api/fleet/epm/packages/shirudo/{v}", space="default", headers={"elastic-api-version": "2023-10-31"})
    print("status:", p.get("item", {}).get("status"))


if __name__ == "__main__":
    main()
