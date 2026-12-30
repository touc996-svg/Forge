"""Compute final acceptance from actual test reports and registry statuses.

This deliberately does not grant production deployment authorization.
Missing inputs, skipped/failing tests and unaccepted capabilities block.
"""
import argparse
import json
import sys
from pathlib import Path
from xml.etree import ElementTree


def evaluate(registry,reports):
    caps=[c for domain in registry["domains"] for feature in domain["features"] for c in feature["capabilities"]]
    features=[feature for domain in registry["domains"] for feature in domain["features"]]
    if len(features)!=50 or [c["id"] for c in caps]!=[f"FORGE-{i:04d}" for i in range(1,251)]:
        raise ValueError("Immutable registry mismatch")
    cases={}
    for path in reports:
        for case in ElementTree.parse(path).iter("testcase"):
            key=(case.get("classname"),case.get("name"))
            if not all(key):
                raise ValueError("Malformed JUnit test identity")
            state="passed"
            for marker in ("failure","error","skipped"):
                if case.find(marker) is not None:
                    state=marker
                    break
            # No subsequent pass hides a failure or skip in supplied reports.
            if key not in cases or cases[key]=="passed":
                cases[key]=state
    counts={s:sum(v==s for v in cases.values()) for s in ("passed","failure","error","skipped")}
    status_counts={}
    for c in caps:
        status_counts[c["status"]]=status_counts.get(c["status"],0)+1
    blockers=[]
    if counts["passed"]<350:
        blockers.append("Fewer than 350 unique passing automated tests")
    if any(counts[k] for k in ("failure","error","skipped")):
        blockers.append("Mandatory suite contains a failure, error or skip")
    if any(c["status"] not in ("local_acceptance_passed","live_provider_acceptance_passed") for c in caps):
        blockers.append("Not all capabilities have accepted evidence")
    return {"unique_tests":len(cases),"test_status":counts,"features_registered":len(features),"capabilities_registered":len(caps),
            "capability_status":status_counts,"engineering_gate_passed":not blockers,"blockers":blockers,
            "scope":"engineering evidence only; image security, trusted signature, and actual runtime deployment gates remain independent"}


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--registry",type=Path,required=True)
    p.add_argument("--junit",type=Path,nargs="+",required=True)
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    result=evaluate(json.loads(args.registry.read_text()),args.junit)
    body=json.dumps(result,indent=2)
    if args.output:
        args.output.write_text(body+"\n")
    print(body)
    if not result["engineering_gate_passed"]:
        sys.exit(1)


if __name__=="__main__":
    main()
