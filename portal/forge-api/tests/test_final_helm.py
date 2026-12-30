import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
HELM = os.getenv("FORGE_HELM_BIN", "helm")
pytestmark = pytest.mark.skipif(
    os.getenv("FORGE_RUN_HELM_TESTS") != "1",
    reason="Explicit local Helm acceptance runtime required",
)
DIGEST = "sha256:" + "a" * 64


def render(*flags):
    return subprocess.run(
        [
            HELM,
            "template",
            "forge-api",
            str(ROOT / "charts/platform-service"),
            "--namespace",
            "staging",
            *flags,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def test_helm_actual_chart_render_security_and_resources():
    result = render(
        "--set",
        "image.requireDigest=true",
        "--set",
        "image.digest=" + DIGEST,
        "--set",
        "autoscaling.enabled=true",
        "--set",
        "podDisruptionBudget.enabled=true",
    )
    assert result.returncode == 0, result.stderr
    docs = {d["kind"]: d for d in yaml.safe_load_all(result.stdout) if d}
    deployment = docs["Deployment"]
    assert "replicas" not in deployment["spec"]
    assert deployment["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"] == 0
    pod = deployment["spec"]["template"]["spec"]
    assert not pod["automountServiceAccountToken"]
    container = pod["containers"][0]
    assert container["image"].endswith("@" + DIGEST)
    assert container["securityContext"]["readOnlyRootFilesystem"]
    assert not container["securityContext"]["allowPrivilegeEscalation"]
    assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert container["resources"]["requests"]["cpu"]
    assert docs["HorizontalPodAutoscaler"]["spec"]["minReplicas"] == 2
    assert docs["PodDisruptionBudget"]["spec"]["minAvailable"] == 1


@pytest.mark.parametrize(
    "value",
    [
        "",
        "latest",
        "sha256:abc",
        "sha256:" + "A" * 64,
        "sha256:" + "a" * 63,
        "sha256:" + "a" * 65,
    ],
)
def test_helm_actual_rejects_mutable_and_invalid_digest(value):
    result = render(
        "--set", "image.requireDigest=true", "--set-string", "image.digest=" + value
    )
    assert result.returncode != 0
    assert "digest" in result.stderr


@pytest.mark.parametrize(
    "setting",
    [
        "autoscaling.minReplicas=0",
        "autoscaling.maxReplicas=1",
        "autoscaling.targetCPUUtilizationPercentage=0",
        "autoscaling.targetCPUUtilizationPercentage=101",
    ],
)
def test_helm_actual_rejects_invalid_hpa_limits(setting):
    result = render("--set", "autoscaling.enabled=true", "--set", setting)
    assert result.returncode != 0
    assert "invalid autoscaling" in result.stderr
