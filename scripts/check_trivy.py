"""Fail closed on malformed or HIGH/CRITICAL image scan results."""
import json
import sys
from pathlib import Path


def verify(data, expected_image=None):
    if not isinstance(data, dict) or data.get("SchemaVersion") != 2:
        raise ValueError("Missing supported Trivy schema")
    if data.get("ArtifactType") != "container_image":
        raise ValueError("Expected container image scan")
    results = data.get("Results")
    if not isinstance(results, list) or not results:
        raise ValueError("No inspected image targets")
    metadata = data.get("Metadata")
    if not isinstance(metadata, dict) or not metadata.get("ImageID"):
        raise ValueError("Missing image identity")
    if expected_image is not None and metadata["ImageID"] != expected_image:
        raise ValueError("Scanned image does not match tested image")
    findings=[]
    for target in results:
        if not isinstance(target,dict) or not target.get("Target"):
            raise ValueError("Malformed scan target")
        vulns=target.get("Vulnerabilities",[])
        if not isinstance(vulns,list):
            raise ValueError("Malformed vulnerability results")
        for vuln in vulns:
            if not isinstance(vuln,dict) or vuln.get("Severity") not in {"UNKNOWN","LOW","MEDIUM","HIGH","CRITICAL"} or not vuln.get("VulnerabilityID"):
                raise ValueError("Malformed vulnerability")
            if vuln["Severity"] in {"HIGH","CRITICAL"}:
                findings.append(vuln["VulnerabilityID"])
    return findings


if __name__=="__main__":
    if len(sys.argv)!=3:
        sys.exit("Usage: check_trivy.py scan.json tested-image-id")
    try:
        blocked=verify(json.loads(Path(sys.argv[1]).read_text()),sys.argv[2])
    except (OSError,ValueError,TypeError,KeyError) as err:
        sys.exit(f"Scan rejected: {err}")
    if blocked:
        sys.exit("Blocked HIGH/CRITICAL: "+", ".join(blocked))
    print("No HIGH/CRITICAL findings in supplied image scan (other release gates still required)")
