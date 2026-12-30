import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
from release_bundle import sign, verify

COMMIT = "a" * 40


@pytest.fixture
def candidate(tmp_path):
    config = b'{"rootfs":{"type":"layers","diff_ids":[]}}'
    image = "sha256:" + hashlib.sha256(config).hexdigest()
    with tarfile.open(tmp_path / "image.tar", "w") as tar:
        for name, data in (
            ("config.json", config),
            (
                "manifest.json",
                json.dumps([{"Config": "config.json", "Layers": []}]).encode(),
            ),
        ):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    (tmp_path / "scan.json").write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactType": "container_image",
                "Metadata": {"ImageID": image},
                "Results": [{"Target": "synthetic-test", "Vulnerabilities": []}],
            }
        )
    )
    (tmp_path / "sbom.json").write_text(
        json.dumps(
            {"bomFormat": "CycloneDX", "components": [{"name": "synthetic-test"}]}
        )
    )
    (tmp_path / "provenance.json").write_text(
        json.dumps(
            {
                "commit": COMMIT,
                "image_id": image,
                "builder": "unit-test",
                "build_started": 1,
                "build_finished": 2,
            }
        )
    )
    return tmp_path


def test_signed_candidate_integrity(candidate):
    key = Ed25519PrivateKey.generate()
    expected = sign(candidate, key)
    assert verify(candidate, key.public_key(), COMMIT) == expected
    with pytest.raises(InvalidSignature):
        verify(candidate, Ed25519PrivateKey.generate().public_key(), COMMIT)
    with pytest.raises(ValueError):
        verify(candidate, key.public_key(), "b" * 40)


@pytest.mark.parametrize(
    "name", ["image.tar", "scan.json", "sbom.json", "provenance.json"]
)
def test_changed_candidate_rejected(candidate, name):
    key = Ed25519PrivateKey.generate()
    sign(candidate, key)
    file = candidate / name
    file.write_bytes(file.read_bytes() + b" ")
    with pytest.raises((InvalidSignature, ValueError, tarfile.TarError)):
        verify(candidate, key.public_key(), COMMIT)


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_signing_blocks_vulnerability(candidate, severity):
    key = Ed25519PrivateKey.generate()
    p = candidate / "scan.json"
    report = json.loads(p.read_text())
    report["Results"][0]["Vulnerabilities"] = [
        {"Severity": severity, "VulnerabilityID": "CVE-TEST"}
    ]
    p.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="block"):
        sign(candidate, key)
