"""Sign and verify an exact Docker archive, scanner results and SBOM.

An offline candidate signature is not a deployment or production authorization.
The trusted verification key must come from outside the bundle.
"""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from check_trivy import verify as verify_scan

FILES = ("image.tar","scan.json","sbom.json","provenance.json")


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing or unsafe release artifact")
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def image_id(path, expected=None):
    """Bind the scanned identity to the archived runtime, including OCI indexes."""
    with tarfile.open(path, "r:*") as archive:
        members = {}
        for member in archive.getmembers():
            if member.isfile():
                if member.name in members:
                    raise ValueError("Duplicate archive member")
                members[member.name] = member

        def file_bytes(name, limit=4 * 1024 * 1024):
            member = members.get(name)
            if member is None or member.size > limit:
                raise ValueError("Missing or oversized archive metadata")
            return archive.extractfile(member).read()

        records = json.loads(file_bytes("manifest.json"))
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("Exactly one image is required")
        config_name = records[0]["Config"]
        config = file_bytes(config_name)
        config_id = "sha256:" + hashlib.sha256(config).hexdigest()
        if expected is None or expected == config_id:
            return config_id

        if not isinstance(expected, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
            raise ValueError("Invalid scanned image identity")

        # Docker's containerd image store can report an OCI index digest
        # instead of the traditional image config digest. Verify the entire
        # descriptor chain and require exactly one matching runnable image.
        index = json.loads(file_bytes("index.json"))
        roots = index.get("manifests")
        if not isinstance(roots, list) or len(roots) != 1 or roots[0].get("digest") != expected:
            raise ValueError("Scanned identity does not match OCI archive root")
        cache = set()

        def blob(descriptor, metadata=False):
            identity = descriptor.get("digest")
            size = descriptor.get("size")
            if not isinstance(identity, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", identity):
                raise ValueError("Invalid OCI descriptor digest")
            name = "blobs/sha256/" + identity.split(":", 1)[1]
            member = members.get(name)
            if member is None or type(size) is not int or size != member.size:
                raise ValueError("Missing or mismatched OCI blob")
            if identity not in cache:
                with archive.extractfile(member) as stream:
                    actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
                if actual != identity:
                    raise ValueError("OCI blob digest mismatch")
                cache.add(identity)
            return json.loads(file_bytes(name)) if metadata else name

        runtimes = []

        def visit(descriptor, depth=0):
            if depth > 4:
                raise ValueError("Excessive OCI index depth")
            document = blob(descriptor, metadata=True)
            media = descriptor.get("mediaType")
            if document.get("schemaVersion") != 2:
                raise ValueError("Unsupported OCI schema")
            if media in (
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
            ):
                children = document.get("manifests")
                if not isinstance(children, list) or not children:
                    raise ValueError("Empty OCI index")
                for child in children:
                    visit(child, depth + 1)
                return
            if media not in (
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ):
                raise ValueError("Unsupported OCI manifest type")
            config_descriptor = document["config"]
            blob(config_descriptor, metadata=True)
            layers = [blob(layer) for layer in document["layers"]]
            annotations = descriptor.get("annotations") or {}
            platform = descriptor.get("platform") or {}
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                if platform.get("os") != "unknown" or platform.get("architecture") != "unknown":
                    raise ValueError("Invalid attestation platform")
                return
            runtimes.append((config_descriptor["digest"], layers))

        visit(roots[0])
        if runtimes != [(config_id, records[0]["Layers"])]:
            raise ValueError("OCI runtime does not match Docker archive manifest")
        return expected


def inspect(root):
    hashes={name:digest(root/name) for name in FILES}
    scan=json.loads((root/"scan.json").read_text())
    metadata=scan.get("Metadata")
    if not isinstance(metadata,dict) or not metadata.get("ImageID"):
        raise ValueError("Missing image identity")
    identity=image_id(root/"image.tar",metadata["ImageID"])
    if verify_scan(scan,identity):
        raise ValueError("HIGH or CRITICAL findings block candidate")
    sbom=json.loads((root/"sbom.json").read_text())
    if sbom.get("bomFormat")!="CycloneDX" or not isinstance(sbom.get("components"),list) or not sbom["components"]:
        raise ValueError("A nonempty CycloneDX SBOM is required")
    provenance=json.loads((root/"provenance.json").read_text())
    if set(provenance)!={"commit","image_id","builder","build_started","build_finished"}:
        raise ValueError("Invalid build provenance")
    if provenance["image_id"]!=identity or not re.fullmatch(r"[a-f0-9]{40}",provenance["commit"]) or not isinstance(provenance["builder"],str) or not provenance["builder"]:
        raise ValueError("Build provenance identity mismatch")
    if any(type(provenance[k]) is not int for k in ("build_started","build_finished")) or provenance["build_finished"]<provenance["build_started"]:
        raise ValueError("Invalid build chronology")
    return {"schema":1,"image_id":identity,"commit":provenance["commit"],"files":hashes}


def sign(root,key):
    manifest=inspect(root)
    payload=canonical(manifest)
    signature=key.sign(payload)
    for name,data in (("manifest.json",payload),("manifest.sig",signature)):
        with (root/name).open("xb") as file:
            file.write(data)
    return manifest


def verify(root,trusted_key,expected_commit):
    if not re.fullmatch(r"[a-f0-9]{40}",expected_commit):
        raise ValueError("Full expected commit required")
    payload=(root/"manifest.json").read_bytes()
    trusted_key.verify((root/"manifest.sig").read_bytes(),payload)
    manifest=json.loads(payload)
    if payload!=canonical(manifest) or manifest!=inspect(root) or manifest["commit"]!=expected_commit:
        raise ValueError("Candidate evidence mismatch")
    return manifest


def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("sign","verify"))
    p.add_argument("directory",type=Path)
    p.add_argument("--key",type=Path,required=True,help="Trusted raw Ed25519 key file, outside bundle")
    p.add_argument("--commit")
    args=p.parse_args()
    if args.action=="sign":
        if args.key.stat().st_mode & 0o077:
            raise ValueError("Private signing key permissions must be owner-only")
        result=sign(args.directory,Ed25519PrivateKey.from_private_bytes(args.key.read_bytes()))
    else:
        result=verify(args.directory,Ed25519PublicKey.from_public_bytes(args.key.read_bytes()),args.commit or "")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
