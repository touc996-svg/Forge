import json
import os

import pytest
from app import kube_read
from fastapi import HTTPException

PROFILE = {"name": "local", "namespace": "staging", "cluster_read": False}


@pytest.mark.parametrize(
    "kind,path",
    [
        ("pods", "/api/v1/namespaces/staging/pods"),
        ("deployments", "/apis/apps/v1/namespaces/staging/deployments"),
        ("services", "/api/v1/namespaces/staging/services"),
        ("events", "/api/v1/namespaces/staging/events"),
    ],
)
def test_kubernetes_fixed_collection_and_redaction(monkeypatch, kind, path):
    def fetch(profile, actual):
        assert actual == path + "?limit=100"
        return {
            "metadata": {"resourceVersion": "10"},
            "items": [
                {
                    "metadata": {
                        "name": "service",
                        "namespace": "staging",
                        "uid": "x",
                        "resourceVersion": "10",
                    },
                    "status": {"phase": "Running", "readyReplicas": 1},
                    "spec": {"containers": [{"env": [{"value": "secret"}]}]},
                    "message": "secret",
                }
            ],
        }

    monkeypatch.setattr(kube_read, "fetch", fetch)
    result = kube_read.discovery(PROFILE, kind)
    assert result["items"][0]["name"] == "service"
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize(
    "kind",
    ["nodes", "namespaces", "secrets", "configmaps", "exec", "delete", "pods/log"],
)
def test_kubernetes_collection_authorization(monkeypatch, kind):
    monkeypatch.setattr(
        kube_read,
        "fetch",
        lambda *_: pytest.fail("Unauthorized collection contacted API"),
    )
    with pytest.raises(HTTPException) as exc:
        kube_read.discovery(PROFILE, kind)
    assert exc.value.status_code == 403


def test_kubernetes_rejects_cross_namespace_response(monkeypatch):
    monkeypatch.setattr(
        kube_read,
        "fetch",
        lambda *_: {
            "metadata": {},
            "items": [{"metadata": {"namespace": "production"}}],
        },
    )
    with pytest.raises(HTTPException) as exc:
        kube_read.discovery(PROFILE, "pods")
    assert exc.value.status_code == 502


@pytest.mark.skipif(
    os.getenv("FORGE_RUN_KUBE_CONTROL_PLANE_TESTS") != "1",
    reason="Explicit disposable TLS Kubernetes control plane required",
)
def test_actual_kubernetes_admission_rbac_helm_rollback(tmp_path):
    import subprocess
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    subprocess.run(
        ["bash", str(root / "scripts/kube_control_plane_drill.sh"), str(tmp_path)],
        cwd=root,
        timeout=120,
        check=True,
    )
    assert (tmp_path / "kubernetes-ready.txt").read_text().strip() == "ok"
    assert (tmp_path / "kubernetes-rbac-allowed.txt").read_text().strip() == "yes"
    assert (tmp_path / "kubernetes-rbac-denied.txt").read_text().strip() == "no"
    assert "denied request" in (tmp_path / "kubernetes-denied.txt").read_text()
    result = json.loads(
        (tmp_path / "kubernetes-authenticated-discovery.json").read_text()
    )
    assert result["items"][0]["images"][0].endswith("a" * 64)
    assert result["items"][0]["readyReplicas"] == 0
    before = json.loads((tmp_path / "kubernetes-drift-before.json").read_text())
    after = json.loads((tmp_path / "kubernetes-drift-after.json").read_text())
    assert before["status"] == "drift"
    assert before["differences"] == ["image_digest"]
    assert after["status"] == "configuration_matches"
    assert after["differences"] == []
    assert before["desired_digest"] == after["desired_digest"]
