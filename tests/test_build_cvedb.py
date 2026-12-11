import http.client
import io
import json
import sqlite3
import urllib.error
import urllib.parse
import zlib
from pathlib import Path

import pytest

import build_cvedb as b

PAGE = json.loads((Path(__file__).parent / "fixtures" / "nvd_page.json").read_text())


def by_id(cve_id):
    return next(v["cve"] for v in PAGE["vulnerabilities"] if v["cve"]["id"] == cve_id)


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "cve.db"
    count = b.build(str(path), [PAGE["vulnerabilities"]])
    con = sqlite3.connect(path)
    yield count, con, path
    con.close()


def test_products_vendor_product():
    assert b.products(by_id("CVE-2023-38408")["configurations"]) == {"openbsd:openssh", "linux:linux_kernel"}
    assert b.products(by_id("CVE-2021-23017")["configurations"]) == {"f5:nginx", "f5:nginx_open_source"}


def test_compact_configs_keeps_only_useful_fields():
    out = b.compact_configs(by_id("CVE-2023-38408")["configurations"])
    assert out == [{"operator": "AND", "nodes": [
        {"cpeMatch": [{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "vulnerable": True,
                       "versionEndExcluding": "9.3"}]},
        {"cpeMatch": [{"criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", "vulnerable": False}]},
    ]}]
    assert b.compact_configs(by_id("CVE-1999-0001")["configurations"])[0]["operator"] is None


def test_cvss_priority_and_primary():
    assert b.cvss(by_id("CVE-2021-23017")["metrics"]) == (7.7, "HIGH")  # v3.1 avant v2
    assert b.cvss(by_id("CVE-2023-38408")["metrics"]) == (9.8, "CRITICAL")  # Primary avant Secondary
    assert b.cvss(by_id("CVE-1999-0001")["metrics"]) == (5.0, "MEDIUM")  # v2 : sévérité hors cvssData
    assert b.cvss({"cvssMetricV30": [{"cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM"}}]}) == (5.3, "MEDIUM")
    assert b.cvss({}) == (None, "")


def test_cve_row_skips_rejected_and_without_cpe():
    assert b.cve_row(by_id("CVE-2020-11111")) is None
    assert b.cve_row(by_id("CVE-2024-99999")) is None


def test_build_rows(db):
    count, con, _ = db
    assert count == 3
    ids = {r[0] for r in con.execute("SELECT id FROM cve")}
    assert ids == {"CVE-2021-23017", "CVE-2023-38408", "CVE-1999-0001"}
    score, sev, descr, blob = con.execute(
        "SELECT score, severity, descr, configs FROM cve WHERE id='CVE-2021-23017'").fetchone()
    assert (score, sev) == (7.7, "HIGH")
    assert len(descr) == b.DESCR_MAX and descr.startswith("A security issue in nginx resolver")
    configs = json.loads(zlib.decompress(blob))
    assert configs[0]["nodes"][0]["cpeMatch"][0] == {
        "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:open_source:*:*:*", "vulnerable": True,
        "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}
    rows = con.execute("SELECT cve_id FROM cpe WHERE product='openbsd:openssh'").fetchall()
    assert rows == [("CVE-2023-38408",)]
    assert con.execute("SELECT count(*) FROM cpe WHERE product='acme:widget'").fetchone() == (0,)
    idx = con.execute("SELECT sql FROM sqlite_master WHERE type='index' AND name='cpe_product'").fetchone()
    assert "product" in idx[0]


def test_meta(db):
    _, con, _ = db
    meta = dict(con.execute("SELECT key, value FROM meta"))
    assert meta["sources"] == "nvd"
    assert meta["cve_count"] == "3"
    assert meta["built_at"].endswith("Z") and "T" in meta["built_at"]


def test_schema_ready_for_other_sources(db):
    _, con, _ = db
    cols = {t: [r[1] for r in con.execute(f"PRAGMA table_info({t})")] for t in ("cve", "cpe", "exploits")}
    assert cols["cve"] == ["id", "score", "severity", "descr", "configs", "kev", "epss"]
    assert cols["cpe"] == ["product", "cve_id", "source"]
    assert cols["exploits"] == ["cve_id", "source", "ref"]
    assert con.execute("SELECT count(*) FROM cve WHERE kev IS NOT NULL OR epss IS NOT NULL").fetchone() == (0,)
    assert con.execute("SELECT DISTINCT source FROM cpe").fetchall() == [("nvd",)]
    assert con.execute("SELECT count(*) FROM exploits").fetchone() == (0,)
    indexes = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"cpe_product", "exploits_cve_id"} <= indexes


def test_build_is_atomic_and_ignores_duplicates(tmp_path):
    path = tmp_path / "cve.db"
    path.write_text("ancienne base")
    vulns = PAGE["vulnerabilities"]
    assert b.build(str(path), [vulns, vulns[:1]]) == 3  # doublon d'une page à l'autre
    assert not (tmp_path / "cve.db.tmp").exists()
    con = sqlite3.connect(path)
    assert con.execute("SELECT count(*) FROM cpe WHERE cve_id='CVE-2021-23017'").fetchone() == (2,)
    con.close()


def fake_api(monkeypatch, total, per_page, fail_first=None, served=None):
    """Simule l'API NVD : renvoie per_page CVE à partir de startIndex."""
    calls = []

    def urlopen(req, timeout=None):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(req.full_url).query)
        calls.append((int(q["startIndex"][0]), req.get_header("Apikey")))
        if fail_first and len(calls) <= len(fail_first):
            code = fail_first[len(calls) - 1]
            raise urllib.error.HTTPError(req.full_url, code, "err", {}, None)
        start = int(q["startIndex"][0])
        vulns = [{"cve": {"id": f"CVE-2000-{i:04d}"}} for i in range(start, min(start + per_page, total if served is None else served))]
        return FakeResp(json.dumps({"totalResults": total, "vulnerabilities": vulns}).encode())

    monkeypatch.setattr(b.urllib.request, "urlopen", urlopen)
    return calls


def test_pagination(monkeypatch):
    calls = fake_api(monkeypatch, total=5, per_page=2)
    sleeps = []
    pages = list(b.iter_pages(sleep=sleeps.append))
    assert [len(p) for p in pages] == [2, 2, 1]
    assert [c[0] for c in calls] == [0, 2, 4]
    assert sleeps == [6, 6]  # quota public sans clé


def test_pagination_with_key_and_max_pages(monkeypatch):
    calls = fake_api(monkeypatch, total=5, per_page=2)
    sleeps = []
    pages = list(b.iter_pages(api_key="k", max_pages=2, sleep=sleeps.append))
    assert len(pages) == 2
    assert calls == [(0, "k"), (2, "k")]
    assert sleeps == [0.6]


def test_retry_on_429(monkeypatch):
    calls = fake_api(monkeypatch, total=1, per_page=2, fail_first=[429, 503])
    sleeps = []
    pages = list(b.iter_pages(sleep=sleeps.append))
    assert len(pages) == 1 and len(calls) == 3
    assert sleeps == [30, 60]


def test_no_retry_on_404(monkeypatch):
    fake_api(monkeypatch, total=1, per_page=2, fail_first=[404])
    with pytest.raises(urllib.error.HTTPError):
        list(b.iter_pages(sleep=lambda s: None))


def test_gives_up_after_max_attempts(monkeypatch):
    calls = fake_api(monkeypatch, total=1, per_page=2, fail_first=[429] * b.MAX_ATTEMPTS)
    with pytest.raises(urllib.error.HTTPError):
        list(b.iter_pages(sleep=lambda s: None))
    assert len(calls) == b.MAX_ATTEMPTS


def test_empty_page_before_total_fails(monkeypatch):
    fake_api(monkeypatch, total=5, per_page=2, served=2)  # l'API s'arrête à 2 sur 5
    with pytest.raises(RuntimeError, match="page vide"):
        list(b.iter_pages(sleep=lambda s: None))


def test_zero_total_fails(monkeypatch):
    fake_api(monkeypatch, total=0, per_page=2)
    with pytest.raises(RuntimeError):
        list(b.iter_pages(sleep=lambda s: None))


def test_retry_on_incomplete_read(monkeypatch):
    """NVD coupe parfois la connexion au milieu d'une réponse."""
    calls = []

    class CutResp(FakeResp):
        def read(self, *a):
            raise http.client.IncompleteRead(b'{"totalRes', 100)

    def urlopen(req, timeout=None):
        calls.append(req.full_url)
        if len(calls) == 1:
            return CutResp()
        return FakeResp(json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2000-0001"}}]}).encode())

    monkeypatch.setattr(b.urllib.request, "urlopen", urlopen)
    sleeps = []
    pages = list(b.iter_pages(sleep=sleeps.append))
    assert len(pages) == 1 and len(calls) == 2
    assert sleeps == [30]


def test_no_retry_on_other_http_exception(monkeypatch):
    calls = []

    def urlopen(req, timeout=None):
        calls.append(1)
        raise http.client.LineTooLong("header line")

    monkeypatch.setattr(b.urllib.request, "urlopen", urlopen)
    with pytest.raises(http.client.LineTooLong):
        b.get_json("https://example.invalid", sleep=lambda s: None)
    assert len(calls) == 1


def test_retry_log_is_escaped_and_truncated(monkeypatch, capsys):
    calls = []

    def urlopen(req, timeout=None):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.URLError("x\n::error::injecté" + "y" * 500)
        return FakeResp(b"{}")

    monkeypatch.setattr(b.urllib.request, "urlopen", urlopen)
    assert b.get_json("https://example.invalid", sleep=lambda s: None) == {}
    err = capsys.readouterr().err
    assert "\n::error::" not in err and len(err.splitlines()[0]) < 300
