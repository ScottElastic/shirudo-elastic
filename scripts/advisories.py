#!/usr/bin/env python3
"""Fetch what the world knows about the CVEs our shields claim to cover: NVD (CVSS, description, affected kernel ranges), CISA KEV
(known exploited) and EPSS (exploit probability). Public APIs, only the CVE ids are sent. Cached for 24 h in data/advisories.json.

  advisories.py            refresh when the cache is older than 24 h
  advisories.py --force    refresh now
  advisories.py --show     print the cache
"""
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
CACHE, SHIELDS = DATA / "advisories.json", DATA / "shields.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "shirudo-cve-validation"}), timeout=40) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and i < tries - 1:
                time.sleep(35)
                continue
            return None
        except Exception:  # noqa: BLE001
            time.sleep(3)
    return None


def kv(s):
    """'6.1.170' -> (6, 1, 170); '7.4-shirudo-ci-20261123' -> (7, 4, 0). Only the leading dotted numbers count."""
    nums = []
    cur = ""
    for ch in s:
        if ch.isdigit():
            cur += ch
        elif ch == "." and cur:
            nums.append(int(cur))
            cur = ""
        else:
            break
    if cur:
        nums.append(int(cur))
    return tuple((nums + [0, 0, 0])[:3])


def kernel_ranges(cve):
    """Affected kernel ranges as [lo, hi) tuples (None = open end), from the CPE matches NVD lists for linux_kernel."""
    out = []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                if not m.get("vulnerable") or ":linux:linux_kernel:" not in crit:
                    continue
                lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                hi_ex, hi_in = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                exact = crit.split(":")[5]
                if not lo and not hi_ex and not hi_in:
                    if exact in ("*", "-", ""):
                        continue
                    lo_t = kv(exact)
                    out.append([list(lo_t), [lo_t[0], lo_t[1], lo_t[2] + 1]])
                    continue
                lo_t = list(kv(lo)) if lo else [0, 0, 0]
                if m.get("versionStartExcluding"):
                    lo_t[2] += 1
                if hi_ex:
                    hi_t = list(kv(hi_ex))
                elif hi_in:
                    t = kv(hi_in)
                    hi_t = [t[0], t[1], t[2] + 1]
                else:
                    hi_t = None
                out.append([lo_t, hi_t])
    uniq = []
    for r in out:                       # NVD lists one CPE match per configuration: the same range can repeat
        if r not in uniq:
            uniq.append(r)
    return uniq


def refresh():
    cves = sorted({c for s in json.loads(SHIELDS.read_text()) for c in s["cves"]})
    kev_doc = get(KEV_URL) or {}
    kev = {v["cveID"]: v for v in kev_doc.get("vulnerabilities", [])}
    epss_doc = get("https://api.first.org/data/v1/epss?cve=" + ",".join(cves)) or {}
    epss = {r["cve"]: r for r in epss_doc.get("data", [])}
    out = {"fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "kev_catalog_version": kev_doc.get("catalogVersion"),
           "sources": {"nvd": "services.nvd.nist.gov/rest/json/cves/2.0", "kev": "cisa.gov known_exploited_vulnerabilities", "epss": "api.first.org/data/v1/epss"},
           "cves": {}}
    for i, c in enumerate(cves):
        d = get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={c}")
        rec = {"id": c, "in_nvd": False}
        if d and d.get("vulnerabilities"):
            n = d["vulnerabilities"][0]["cve"]
            m = n.get("metrics", {})
            score = None
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if m.get(k):
                    cd = m[k][0]["cvssData"]
                    score = {"base": cd["baseScore"], "severity": cd["baseSeverity"], "vector": cd.get("vectorString"), "version": cd.get("version")}
                    break
            desc = next((x["value"] for x in n.get("descriptions", []) if x["lang"] == "en"), "")
            rec.update({"in_nvd": True, "published": n.get("published"), "nvd_status": n.get("vulnStatus"), "cvss": score,
                        "description": desc[:400], "kernel_ranges": kernel_ranges(n),
                        "references": [r["url"] for r in n.get("references", [])][:3]})
        k = kev.get(c)
        rec["kev"] = ({"listed": True, "added": k.get("dateAdded"), "due": k.get("dueDate"), "ransomware": k.get("knownRansomwareCampaignUse"),
                       "action": (k.get("requiredAction") or "")[:200]} if k else {"listed": False})
        e = epss.get(c)
        rec["epss"] = {"score": float(e["epss"]), "percentile": float(e["percentile"]), "date": e.get("date")} if e else None
        out["cves"][c] = rec
        if i < len(cves) - 1:
            time.sleep(7)          # NVD allows 5 requests per 30 s without a key
    CACHE.write_text(json.dumps(out, indent=1) + "\n")
    return out


def load(max_age_h=24):
    if CACHE.exists():
        c = json.loads(CACHE.read_text())
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(c["fetched_at"])).total_seconds() / 3600
        if age < max_age_h:
            return c
    return refresh()


if __name__ == "__main__":
    c = refresh() if "--force" in sys.argv else load()
    print("advisories fetched", c["fetched_at"], "| KEV catalog", c.get("kev_catalog_version"))
    for k, v in c["cves"].items():
        r = v.get("kernel_ranges", [])
        cvss = (v.get("cvss") or {})
        print(f"  {k}: nvd={v['in_nvd']} cvss={cvss.get('base')} {cvss.get('severity')} kev={v['kev']['listed']} epss={(v.get('epss') or {}).get('score')} "
              f"kernel ranges={len(r)} newest-end={max((tuple(x[1]) for x in r if x[1]), default=None)} open-ended={any(x[1] is None for x in r)}")
