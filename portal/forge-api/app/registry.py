"""Validate the immutable capability taxonomy and evidence metadata."""

import json
from pathlib import Path
from xml.etree import ElementTree

STATUSES = {
    "specified",
    "implemented_unverified",
    "local_acceptance_passed",
    "live_provider_acceptance_passed",
    "blocked_external",
}
REQUIRED = {
    "id",
    "name",
    "feature",
    "domain",
    "implementation_files",
    "entry_point",
    "authorization",
    "external_dependencies",
    "tests",
    "acceptance_criteria",
    "evidence",
    "status",
    "known_limitations",
}


def validate_registry(registry, root=None, previous=None):
    domains = registry["domains"]
    assert len(domains) == 13
    assert [d["id"] for d in domains] == list(range(1, 14))
    features = [f for d in domains for f in d["features"]]
    assert [f["id"] for f in features] == list(range(1, 51))
    caps = []
    for d in domains:
        for f in d["features"]:
            assert len(f["capabilities"]) == 5
            for c in f["capabilities"]:
                assert REQUIRED <= set(c)
                assert c["feature"] == f["id"] and c["domain"] == d["id"]
                assert c["status"] in STATUSES
                if c["status"] in {
                    "local_acceptance_passed",
                    "live_provider_acceptance_passed",
                }:
                    assert (
                        c["implementation_files"]
                        and c["tests"]
                        and c["evidence"]
                        and c["entry_point"]
                    )
                    if root:
                        for path in c["implementation_files"] + c["evidence"]:
                            assert (root / path).is_file(), path
                        reports = [
                            root / ref for ref in c["evidence"] if ref.endswith(".xml")
                        ]
                        observed = set()
                        for report in reports:
                            for case in ElementTree.parse(report).iter("testcase"):
                                if not any(
                                    case.find(tag) is not None
                                    for tag in ("failure", "error", "skipped")
                                ):
                                    observed.add(case.get("name"))
                        for test in c["tests"]:
                            assert "::" in test and test.split("::")[-1] in observed, (
                                "Missing passing test evidence: " + test
                            )
                if c["status"] == "live_provider_acceptance_passed":
                    assert any("provider" in ref for ref in c["evidence"])
                caps.append(c)
    assert [c["id"] for c in caps] == [f"FORGE-{i:04d}" for i in range(1, 251)]
    if previous is not None:
        old = validate_registry(previous, root)
        for before, after in zip(old, caps, strict=True):
            for key in ("id", "name", "feature", "domain"):
                assert before[key] == after[key], "Immutable capability changed"
            if before["status"] == "specified":
                assert after["status"] in {
                    "specified",
                    "implemented_unverified",
                    "blocked_external",
                }, "Unverified capability cannot jump directly to acceptance"
            if before["status"] == "blocked_external":
                assert after["status"] in {
                    "blocked_external",
                    "implemented_unverified",
                    "specified",
                }, "Blocked capability needs implementation review"
    return caps


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Registry validation requires assertions enabled")
    root = Path(__file__).resolve().parents[3]
    caps = validate_registry(
        json.loads((Path(__file__).parent / "data/registry.json").read_text()), root
    )
    print(f"Validated {len(caps)} immutable capability IDs")
