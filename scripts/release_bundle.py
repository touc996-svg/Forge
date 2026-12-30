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


def image_id(path):
    # Verify image config content, not just the archive-provided filename/tag.
    with tarfile.open(path,"r:*") as archive:
        manifest_file=archive.extractfile("manifest.json")
        if manifest_file is None:
            raise ValueError("Docker archive manifest missing")
        records=json.loads(manifest_file.read(1024*1024))
        if not isinstance(records,list) or len(records)!=1:
            raise ValueError("Exactly one image is required")
        config_name=records[0]["Config"]
        member=archive.getmember(config_name)
        if not member.isfile() or member.size>4*1024*1024:
            raise ValueError("Invalid image config")
        config=archive.extractfile(member).read()
        return "sha256:"+hashlib.sha256(config).hexdigest()


def inspect(root):
    hashes={name:digest(root/name) for name in FILES}
    identity=image_id(root/"image.tar")
    if verify_scan(json.loads((root/"scan.json").read_text()),identity):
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
