"""Adversarial boundaries for each new approval-bound record schema."""

import pytest
from app.operations import validate
from fastapi import HTTPException

VALID = {
    "service": {
        "owner": "platform",
        "dependencies": ["other"],
        "documentation": "https://github.com/example/service",
        "lifecycle": "active",
    },
    "slo": {
        "service": "demo",
        "target_ppm": 999000,
        "window_seconds": 86400,
        "minimum_requests": 100,
    },
    "cost": {
        "environment": "development",
        "owner": "team",
        "provider": "local",
        "period": "2026-01",
        "cents": 0,
        "source_digest": "a" * 64,
    },
    "incident": {
        "service": "demo",
        "severity": "high",
        "state": "open",
        "evidence": [],
    },
    "finding": {
        "owner": "team",
        "control": "AC-2",
        "severity": "high",
        "state": "open",
        "evidence": [],
    },
    "environment": {
        "service": "demo",
        "environment": "staging",
        "image_digest": "forge/app@sha256:" + "a" * 64,
        "replicas": 2,
    },
    "runbook": {
        "steps": [
            {
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
            }
        ]
    },
    "template": {"template": "python-api", "revision": 1},
    "deployment": {
        "service": "demo",
        "environment": "development",
        "deployed": 100,
        "committed": 90,
        "status": "success",
        "recovered": None,
        "rework": False,
        "source_digest": "b" * 64,
    },
}

CASES = [
    ("service", "owner", "-root"),
    ("service", "owner", None),
    ("service", "owner", "team/name"),
    ("service", "dependencies", "other"),
    ("service", "dependencies", [{}]),
    ("service", "dependencies", ["other", "other"]),
    ("service", "dependencies", ["other" + str(i) for i in range(31)]),
    ("service", "dependencies", ["../other"]),
    ("service", "documentation", "http://github.com/example/service"),
    ("service", "documentation", "https://github.com.evil.example/x/y"),
    ("service", "documentation", "https://github.com/example/service?token=secret"),
    ("service", "documentation", "https://github.com/example/service#anchor"),
    ("service", "documentation", None),
    ("service", "documentation", "https://github.com/a/" + "x" * 251),
    ("service", "lifecycle", "deleted"),
    ("service", "lifecycle", {}),
    ("slo", "service", "/etc/passwd"),
    ("slo", "target_ppm", 899999),
    ("slo", "target_ppm", 1000000),
    ("slo", "target_ppm", True),
    ("slo", "target_ppm", "999000"),
    ("slo", "target_ppm", 999000.0),
    ("slo", "window_seconds", 3599),
    ("slo", "window_seconds", 30 * 86400 + 1),
    ("slo", "window_seconds", None),
    ("slo", "minimum_requests", 0),
    ("slo", "minimum_requests", 10000001),
    ("slo", "minimum_requests", False),
    ("incident", "service", "demo/other"),
    ("incident", "severity", "emergency"),
    ("incident", "severity", []),
    ("incident", "state", "closed"),
    ("incident", "state", "resolved"),
    ("incident", "evidence", "test"),
    ("incident", "evidence", ["e", "e"]),
    ("incident", "evidence", ["../../secret"]),
    ("incident", "evidence", ["e" + str(i) for i in range(31)]),
    ("finding", "owner", "team\nother"),
    ("finding", "control", "AC 2"),
    ("finding", "control", 0),
    ("finding", "severity", "urgent"),
    ("finding", "state", "ignored"),
    ("finding", "state", "accepted"),
    ("finding", "state", "fixed"),
    ("finding", "evidence", {"id": "test"}),
    ("finding", "evidence", [None]),
    ("environment", "service", False),
    ("environment", "environment", "test"),
    ("environment", "environment", None),
    ("environment", "image_digest", "forge/app@sha256:" + "A" * 64),
    ("environment", "image_digest", "forge/app@sha256:" + "a" * 65),
    ("environment", "image_digest", "forge/app:tag"),
    ("environment", "image_digest", "https://user:pass@forge/app@sha256:" + "a" * 64),
    ("environment", "image_digest", []),
    ("environment", "replicas", True),
    ("environment", "replicas", 21),
    ("environment", "replicas", -1),
    ("environment", "replicas", 2.5),
    ("runbook", "steps", {}),
    ("runbook", "steps", []),
    ("runbook", "steps", [{"action": "network.check"}]),
    (
        "runbook",
        "steps",
        [{"action": "network.check", "parameters": {}, "command": "sh"}],
    ),
    ("runbook", "steps", [{"action": "terraform.apply", "parameters": {}}]),
    (
        "runbook",
        "steps",
        [{"action": "artifact.digest", "parameters": {"content": "private"}}],
    ),
    (
        "runbook",
        "steps",
        [
            {
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.1/24", "10.0.1.0/24"]},
            }
        ],
    ),
    ("runbook", "steps", [{"action": {}, "parameters": {}}]),
    ("runbook", "steps", [VALID["runbook"]["steps"][0]] * 11),
    ("template", "template", "shell"),
    ("template", "template", None),
    ("template", "revision", 0),
    ("template", "revision", 2),
    ("template", "revision", True),
    ("deployment", "service", "../demo"),
    ("deployment", "environment", "qa"),
    ("deployment", "deployed", 0),
    ("deployment", "deployed", True),
    ("deployment", "deployed", 10**12),
    ("deployment", "committed", 101),
    ("deployment", "committed", 0),
    ("deployment", "committed", "90"),
    ("deployment", "status", "pending"),
    ("deployment", "recovered", 130),
    ("deployment", "rework", 1),
    ("deployment", "rework", "true"),
    ("deployment", "source_digest", None),
    ("deployment", "source_digest", "a" * 63),
    ("deployment", "source_digest", "a" * 65),
]


@pytest.mark.parametrize(
    "kind,field,value", CASES, ids=[f"{k}-{f}-{i}" for i, (k, f, _) in enumerate(CASES)]
)
def test_record_field_adversarial_validation(kind, field, value):
    with pytest.raises(HTTPException) as err:
        validate(
            kind,
            {
                "name": "record",
                "base_version": 0,
                "data": {**VALID[kind], field: value},
            },
        )
    assert err.value.status_code == 422


@pytest.mark.parametrize("kind", sorted(VALID))
def test_valid_operational_schema(kind):
    data = VALID[kind]
    params = {"name": "record", "base_version": 0, "data": data}
    assert validate(kind, params) == params


@pytest.mark.parametrize("kind", sorted(VALID))
def test_unknown_record_data_fields_rejected(kind):
    with pytest.raises(HTTPException) as err:
        validate(
            kind,
            {
                "name": "record",
                "base_version": 0,
                "data": {**VALID[kind], "shell": "echo unsafe"},
            },
        )
    assert err.value.status_code == 422


@pytest.mark.parametrize("kind", sorted(VALID))
def test_missing_record_data_fields_rejected(kind):
    data = dict(VALID[kind])
    del data[next(iter(data))]
    with pytest.raises(HTTPException) as err:
        validate(kind, {"name": "record", "base_version": 0, "data": data})
    assert err.value.status_code == 422


@pytest.mark.parametrize(
    "name",
    [
        "..",
        "../escape",
        "/root",
        "a/b",
        "a%2fb",
        "a\\b",
        "a\n",
        "a b",
        "-a",
        "x" * 64,
        "é",
        "",
    ],
)
def test_unsafe_record_names(name):
    with pytest.raises(HTTPException) as err:
        validate("finding", {"name": name, "base_version": 0, "data": VALID["finding"]})
    assert err.value.status_code == 422


@pytest.mark.parametrize("base", [-1, 10**9 + 1, True, 0.5, None, "0"])
def test_invalid_revision_versions(base):
    with pytest.raises(HTTPException) as err:
        validate(
            "finding",
            {"name": "record", "base_version": base, "data": VALID["finding"]},
        )
    assert err.value.status_code == 422
