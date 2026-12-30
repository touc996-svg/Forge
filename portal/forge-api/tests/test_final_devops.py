import json

import pytest
from app import devops_read
from fastapi import HTTPException


@pytest.mark.parametrize(
    "provider,kind,run_id,host,collection,endpoint",
    [
        (
            "github",
            "workflows",
            None,
            "api.github.com",
            "workflows",
            "/actions/workflows",
        ),
        ("github", "runs", None, "api.github.com", "workflow_runs", "/actions/runs"),
        (
            "github",
            "artifacts",
            7,
            "api.github.com",
            "artifacts",
            "/actions/runs/7/artifacts",
        ),
        (
            "azure-devops",
            "workflows",
            None,
            "dev.azure.com",
            "value",
            "/_apis/pipelines",
        ),
        ("azure-devops", "runs", None, "dev.azure.com", "value", "/_apis/build/builds"),
        (
            "azure-devops",
            "artifacts",
            7,
            "dev.azure.com",
            "value",
            "/_apis/build/builds/7/artifacts",
        ),
    ],
)
def test_fixed_provider_reads_and_redaction(
    monkeypatch, provider, kind, run_id, host, collection, endpoint
):
    monkeypatch.setenv("FORGE_DEVOPS_SECRET_TEST", "synthetic-credential")
    profile = {
        "name": "test",
        "provider": provider,
        "organization": "org",
        "repository": "repo",
        "credential_env": "FORGE_DEVOPS_SECRET_TEST",
    }

    def fetch(actual_host, path, headers):
        assert actual_host == host
        assert endpoint in path
        assert "Authorization" in headers
        return {
            collection: [
                {
                    "id": 7,
                    "name": "build",
                    "token": "secret-not-for-output",
                    "url": "https://private",
                }
            ]
        }

    monkeypatch.setattr(devops_read, "get_json", fetch)
    result = devops_read.discover(profile, kind, run_id)
    assert result["items"][0]["id"] == 7
    assert "secret-not-for-output" not in json.dumps(result)
    assert "https://private" not in json.dumps(result)


def test_devops_profile_scope_and_private_file(monkeypatch, tmp_path):
    path = tmp_path / "profiles.json"
    profile = {
        "tenant": "one",
        "project": "p",
        "name": "test",
        "provider": "github",
        "organization": "org",
        "repository": "repo",
        "credential_env": "FORGE_DEVOPS_SECRET_TEST",
        "zero_cost_verified": True,
    }
    path.write_text(json.dumps([profile]))
    path.chmod(0o600)
    monkeypatch.setenv("FORGE_DEVOPS_PROFILES", str(path))
    assert devops_read.profiles("one", "p")["test"] == profile
    assert devops_read.profiles("two", "p") == {}
    assert devops_read.profiles("one", "other") == {}
    path.chmod(0o644)
    with pytest.raises(HTTPException):
        devops_read.profiles("one", "p")


@pytest.mark.parametrize(
    "kind,run_id",
    [
        ("trigger", 1),
        ("cancel", 1),
        ("artifacts", None),
        ("artifacts", -1),
        ("runs", True),
        ("logs", 1),
    ],
)
def test_mutation_and_invalid_reads_rejected(monkeypatch, kind, run_id):
    monkeypatch.setenv("FORGE_DEVOPS_SECRET_TEST", "synthetic-credential")

    def forbidden(*_args):
        pytest.fail("Provider must not be contacted")

    monkeypatch.setattr(devops_read, "get_json", forbidden)
    with pytest.raises(HTTPException):
        devops_read.discover(
            {
                "name": "test",
                "provider": "github",
                "organization": "org",
                "repository": "repo",
                "credential_env": "FORGE_DEVOPS_SECRET_TEST",
            },
            kind,
            run_id,
        )
