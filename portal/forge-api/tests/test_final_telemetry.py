from app.main import app
from app.telemetry import BUCKETS, Metrics
from fastapi.testclient import TestClient


def test_actual_metrics_auth_and_requests(monkeypatch):
    monkeypatch.delenv("FORGE_METRICS_TOKEN", raising=False)
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 503
        monkeypatch.setenv("FORGE_METRICS_TOKEN", "s" * 40)
        assert client.get("/metrics").status_code == 401
        assert (
            client.get(
                "/metrics", headers={"Authorization": "Bearer wrong"}
            ).status_code
            == 401
        )
        assert client.get("/health?secret=should-not-appear").status_code == 200
        response = client.get(
            "/metrics", headers={"Authorization": "Bearer " + "s" * 40}
        )
        assert response.status_code == 200
        assert (
            'forge_http_requests_total{method="GET",status_class="2xx"}'
            in response.text
        )
        assert "should-not-appear" not in response.text
        assert "s" * 40 not in response.text
        assert 'le="+Inf"' in response.text


def test_histogram_cumulative_and_bounded_labels():
    m = Metrics()
    for duration in (0.001, 0.1, 1.0, 12.0):
        m.begin()
        m.observe("malicious-label", 200, duration)
    result = m.render()
    assert 'method="OTHER"' in result
    assert "malicious-label" not in result
    assert "forge_http_inflight 0" in result
    assert m.data[("OTHER", "2xx")][0] == 4
    assert list(m.data[("OTHER", "2xx")][2]) == [
        sum(d <= b for d in (0.001, 0.1, 1.0, 12.0)) for b in BUCKETS
    ]
