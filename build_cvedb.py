#!/usr/bin/env python3
"""Construit la base CVE SQLite compacte de DataVuln depuis l'API NVD 2.0.

Bibliothèque standard uniquement. Schéma : voir SCHEMA.md.
Usage : python build_cvedb.py [-o cve.db] [--max-pages N]
"""

import argparse
import http.client
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
SOURCE = "nvd"
DESCR_MAX = 160
KEEP = ("criteria", "vulnerable", "versionStartIncluding", "versionStartExcluding",
        "versionEndIncluding", "versionEndExcluding")
RETRY_STATUS = {403, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 6

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE cve (id TEXT PRIMARY KEY, score REAL, severity TEXT, descr TEXT, configs BLOB,
                  kev INTEGER, epss REAL);
CREATE TABLE cpe (product TEXT, cve_id TEXT, source TEXT NOT NULL);
CREATE TABLE exploits (cve_id TEXT, source TEXT, ref TEXT);
CREATE INDEX exploits_cve_id ON exploits(cve_id);
"""


def get_json(url, api_key=None, sleep=time.sleep):
    """GET JSON avec nouvelles tentatives (403/429/5xx, erreurs réseau, réponse coupée)."""
    headers = {"User-Agent": "DataVuln-build"}
    if api_key:
        headers["apiKey"] = api_key
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code not in RETRY_STATUS or attempt == MAX_ATTEMPTS:
                raise
            err = f"HTTP {e.code}"
        except (urllib.error.URLError, http.client.IncompleteRead, TimeoutError, ConnectionError) as e:
            if attempt == MAX_ATTEMPTS:
                raise
            err = repr(e)[:200]  # texte venant du réseau : échappé et tronqué dans les logs
        wait = 30 * attempt
        print(f"  {err}, nouvelle tentative dans {wait} s ({attempt}/{MAX_ATTEMPTS - 1})", file=sys.stderr)
        sleep(wait)


def iter_pages(api_key=None, max_pages=None, sleep=time.sleep):
    """Produit les pages de l'API une par une (jamais toute la base en mémoire)."""
    pause = 0.6 if api_key else 6
    start, total, page = 0, None, 0
    while total is None or start < total:
        if max_pages is not None and page >= max_pages:
            return
        if page:
            sleep(pause)
        url = API_URL + "?" + urllib.parse.urlencode({"startIndex": start, "resultsPerPage": PAGE_SIZE})
        data = get_json(url, api_key, sleep)
        if total is None:
            total = data["totalResults"]
            if not total:
                raise RuntimeError("l'API NVD annonce 0 CVE")
        vulns = data.get("vulnerabilities") or []
        if not vulns:
            raise RuntimeError(f"page vide à startIndex={start} sur {total} : base incomplète")
        page += 1
        print(f"page {page} : {start + len(vulns)}/{total}", file=sys.stderr)
        yield vulns
        start += len(vulns)


def cvss(metrics):
    """(score, sévérité) : CVSS v3.1, sinon v3.0, sinon v2 ; métrique « Primary » de préférence."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = m.get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity") or m.get("baseSeverity") or ""
    return None, ""


def compact_configs(configs):
    """Garde operator + nodes[].cpeMatch[] réduits aux champs utiles."""
    return [{"operator": conf.get("operator"),
             "nodes": [{"cpeMatch": [{k: m[k] for k in KEEP if k in m} for m in node.get("cpeMatch", [])]}
                       for node in conf.get("nodes", [])]}
            for conf in configs]


def products(configs):
    """Ensemble des « vendor:product » (champs 3 et 4 du CPE 2.3)."""
    out = set()
    for conf in configs:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 4:
                    out.add(f"{parts[3]}:{parts[4]}")
    return out


def cve_row(cve):
    """(ligne cve, produits) ou None si la CVE est rejetée ou sans configuration CPE."""
    configs = cve.get("configurations") or []
    if cve.get("vulnStatus") == "Rejected" or not configs:
        return None
    score, severity = cvss(cve.get("metrics") or {})
    descr = next((d["value"][:DESCR_MAX] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    blob = zlib.compress(json.dumps(compact_configs(configs), separators=(",", ":")).encode(), 9)
    return (cve["id"], score, severity, descr, blob), products(configs)


def build(path, pages):
    """Écrit la base dans path de façon atomique ; renvoie le nombre de CVE gardées."""
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    con = sqlite3.connect(tmp)
    con.executescript(SCHEMA)
    count = 0
    for vulns in pages:
        for item in vulns:
            res = cve_row(item["cve"])
            if res is None:
                continue
            row, prods = res
            if con.execute("INSERT OR IGNORE INTO cve (id, score, severity, descr, configs) VALUES (?,?,?,?,?)", row).rowcount:
                con.executemany("INSERT INTO cpe VALUES (?,?,?)", [(p, row[0], SOURCE) for p in sorted(prods)])
                count += 1
        con.commit()
    con.execute("CREATE INDEX cpe_product ON cpe(product)")
    meta = {"sources": SOURCE, "cve_count": str(count),
            "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    con.executemany("INSERT INTO meta VALUES (?,?)", meta.items())
    con.commit()
    con.execute("VACUUM")
    con.close()
    os.replace(tmp, path)
    return count


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("-o", "--output", default="cve.db", help="fichier SQLite produit (défaut : cve.db)")
    p.add_argument("--max-pages", type=int, help="limite le nombre de pages de 2000 CVE (tests)")
    args = p.parse_args(argv)
    count = build(args.output, iter_pages(os.environ.get("NVD_API_KEY") or None, args.max_pages))
    print(f"{count} CVE écrites dans {args.output} ({os.path.getsize(args.output) / 1e6:.1f} Mo)")


if __name__ == "__main__":
    main()
