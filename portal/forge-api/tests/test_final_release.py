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


def oci_candidate(candidate, corrupt_layer=False, wrong_runtime=False):
    blobs = {}

    def descriptor(data, media):
        identity = hashlib.sha256(data).hexdigest()
        name = "blobs/sha256/" + identity
        blobs[name] = data
        return {"mediaType": media, "digest": "sha256:" + identity, "size": len(data)}

    config = descriptor(
        b'{"rootfs":{"type":"layers","diff_ids":[]}}',
        "application/vnd.oci.image.config.v1+json",
    )
    layer = descriptor(
        b"synthetic layer bytes", "application/vnd.oci.image.layer.v1.tar"
    )
    manifest = descriptor(
        json.dumps({"schemaVersion": 2, "config": config, "layers": [layer]}).encode(),
        "application/vnd.oci.image.manifest.v1+json",
    )
    manifest["platform"] = {"os": "linux", "architecture": "arm64"}
    attestation = descriptor(
        json.dumps({"schemaVersion": 2, "config": config, "layers": []}).encode(),
        "application/vnd.oci.image.manifest.v1+json",
    )
    attestation["platform"] = {"os": "unknown", "architecture": "unknown"}
    attestation["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
    index = descriptor(
        json.dumps({"schemaVersion": 2, "manifests": [manifest, attestation]}).encode(),
        "application/vnd.oci.image.index.v1+json",
    )

    def name(d):
        return "blobs/sha256/" + d["digest"].split(":")[1]

    if corrupt_layer:
        blobs[name(layer)] = b"x" * len(blobs[name(layer)])
    legacy_config = name(config)
    if wrong_runtime:
        legacy_config = "other.json"
        blobs[legacy_config] = (
            b'{"rootfs":{"type":"layers","diff_ids":[]},"other":true}'
        )
    blobs["manifest.json"] = json.dumps(
        [{"Config": legacy_config, "Layers": [name(layer)]}]
    ).encode()
    blobs["index.json"] = json.dumps(
        {"schemaVersion": 2, "manifests": [index]}
    ).encode()

    with tarfile.open(candidate / "image.tar", "w") as tar:
        for filename, data in blobs.items():
            entry = tarfile.TarInfo(filename)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))

    for filename, field in (("scan.json", "Metadata"), ("provenance.json", None)):
        p = candidate / filename
        data = json.loads(p.read_text())
        if field:
            data[field]["ImageID"] = index["digest"]
        else:
            data["image_id"] = index["digest"]
        p.write_text(json.dumps(data))

    return index["digest"]


def test_oci_index_candidate_signature(candidate):
    identity = oci_candidate(candidate)
    key = Ed25519PrivateKey.generate()
    assert sign(candidate, key)["image_id"] == identity
    assert verify(candidate, key.public_key(), COMMIT)["image_id"] == identity


@pytest.mark.parametrize("case", ["layer", "runtime", "identity"])
def test_oci_candidate_rejects_mismatch(candidate, case):
    oci_candidate(
        candidate, corrupt_layer=case == "layer", wrong_runtime=case == "runtime"
    )
    if case == "identity":
        p = candidate / "scan.json"
        data = json.loads(p.read_text())
        data["Metadata"]["ImageID"] = "sha256:" + "0" * 64
        p.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        sign(candidate, Ed25519PrivateKey.generate())
