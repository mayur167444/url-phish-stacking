import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from backend.main import create_app  # noqa: E402
from tests.helpers import save_tiny_model  # noqa: E402


@pytest.fixture(scope="module")
def models_dir(tmp_path_factory):
    path = tmp_path_factory.mktemp("models")
    save_tiny_model(path)
    return path


@pytest.fixture
def client(models_dir, tmp_path):
    with TestClient(create_app(models_dir, tmp_path / "test.db")) as c:
        yield c


def scan(client, url="hxxp://verify-login[.]test/account/index.php?id=1"):
    return client.post("/api/analyze", json={"url": url})


def upload(client, text):
    return client.post("/api/analyze/batch", files={"file": ("u.csv", text, "text/csv")})


def test_health(client):
    body = client.get("/api/health").json()
    assert body["loaded_modes"] == ["url_only"]
    assert body["is_synthetic_smoke_test"] is True


def test_analyze(client):
    body = scan(client).json()
    assert body["verdict"] in ("Authentic", "Suspicious", "Phishing")
    assert 0 <= body["risk_score"] <= 100
    assert body["defanged_url"].startswith("hxxp://verify-login[.]test")
    assert 0 < len(body["top_reasons"]) <= 8
    assert body["dns_status"] == "skipped"


def test_analyze_rejects_bad_scheme(client):
    assert scan(client, "javascript:alert(1)").status_code == 422
    assert client.post("/api/analyze", json={}).status_code == 422


def test_untrained_mode(client):
    r = client.post("/api/analyze", json={"url": "example.com", "mode": "url_dns"})
    assert r.status_code == 503
    assert "ml.train" in r.json()["detail"]


def test_no_model_at_all(tmp_path):
    with TestClient(create_app(tmp_path, tmp_path / "x.db")) as c:
        assert c.get("/api/metrics").status_code == 404
        assert scan(c).status_code == 503


def test_history_and_delete(client):
    scan_id = scan(client).json()["scan_id"]
    scan(client, "https://river.example/about")
    listing = client.get("/api/scans", params={"search": "verify-login"}).json()
    assert listing["total"] == 1
    assert client.get("/api/scans", params={"search": "%"}).json()["total"] == 0
    assert client.get(f"/api/scans/{scan_id}").json()["scan_id"] == scan_id
    assert client.delete(f"/api/scans/{scan_id}").status_code == 200
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_batch_and_formula_injection(client):
    r = upload(client, 'url\nexample.com\n"=HYPERLINK(1)"\nhxxp://a[.]test/x\n')
    body = r.json()
    assert body["total"] == 3
    assert body["counts"]["Invalid"] == 1
    assert "'=HYPERLINK(1)" in body["csv"]


def test_batch_limits(client):
    assert upload(client, "link\nexample.com\n").status_code == 400
    assert upload(client, "url\n" + "example.com\n" * 501).status_code == 400
    assert upload(client, "url\n" + "a" * (5 * 1024 * 1024)).status_code == 413


def test_export_and_cache(client):
    scan(client)
    r = client.get("/api/export/scans.csv")
    assert r.status_code == 200 and "verdict" in r.text.splitlines()[0]
    assert client.get("/api/dns-cache/stats").json()["rows"] == 0
    assert client.post("/api/dns-cache/clear").json() == {"cleared": 0}
