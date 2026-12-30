import runpy
from pathlib import Path

import pytest

verify = runpy.run_path(
    str(Path(__file__).resolve().parents[3] / "scripts/check_trivy.py")
)["verify"]


def report(vulnerabilities):
    return {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": "sha256:" + "a" * 64},
        "Results": [{"Target": "synthetic", "Vulnerabilities": vulnerabilities}],
    }


def test_gate_blocks_unfixed_high():
    assert verify(
        report(
            [
                {
                    "Severity": "HIGH",
                    "VulnerabilityID": "CVE-SYNTHETIC",
                    "FixedVersion": "",
                }
            ]
        )
    ) == ["CVE-SYNTHETIC"]


def test_gate_blocks_critical():
    assert verify(
        report([{"Severity": "CRITICAL", "VulnerabilityID": "CVE-SYNTHETIC"}])
    )


def test_gate_allows_low_only():
    assert (
        verify(report([{"Severity": "LOW", "VulnerabilityID": "CVE-SYNTHETIC"}])) == []
    )


def test_gate_rejects_empty_results():
    data = report([])
    data["Results"] = []
    with pytest.raises(ValueError):
        verify(data)


def test_gate_rejects_missing_identity():
    data = report([])
    data["Metadata"] = {}
    with pytest.raises(ValueError):
        verify(data)


def test_gate_rejects_malformed_finding():
    with pytest.raises(ValueError):
        verify(report([{"Severity": "NOT_A_SEVERITY"}]))


def test_gate_rejects_wrong_image_identity():
    with pytest.raises(ValueError):
        verify(report([]), "sha256:" + "b" * 64)
