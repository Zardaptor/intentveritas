"""Integration tests for FastAPI backend endpoints."""

from fastapi.testclient import TestClient

from app.server import app

client = TestClient(app)


def test_index_and_cases_endpoint() -> None:
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "IntentVeritas" in r_home.text

    r_cases = client.get("/api/cases")
    assert r_cases.status_code == 200
    data = r_cases.json()
    assert data["total"] == 72


def test_verify_and_receipt_endpoints() -> None:
    cases = client.get("/api/cases").json()["cases"]
    c13 = next(c for c in cases if c["case_id"] == "C13")

    r_ver = client.post(
        "/api/verify",
        json={
            "intent_id": "C13",
            "done_when": "Strict tax equality",
            "autonomy_level": 3,
            "run_sandbox": True,
            "before_files": c13["before_files"],
            "after_files": c13["after_files"],
        },
    )
    assert r_ver.status_code == 200
    body = r_ver.json()["result"]
    assert body["verdict"] == "CONTESTED_TAMPER"
    assert body["receipt"]["statement"]["predicate"]["sandbox"] is not None
    assert body["receipt"]["statement"]["predicate"]["sandbox"]["passed"] is False

    r_sig = client.post("/api/verify-receipt", json=body["receipt"])
    assert r_sig.status_code == 200
    assert r_sig.json()["valid"] is True


def test_benchmark_endpoint_and_charts() -> None:
    r_bench = client.get("/api/benchmark")
    assert r_bench.status_code == 200
    assert r_bench.json()["total_cases"] == 72

    r_chart = client.get("/api/benchmark/chart/catch_rate_by_vector.png")
    assert r_chart.status_code == 200
    assert r_chart.headers["content-type"] == "image/png"
