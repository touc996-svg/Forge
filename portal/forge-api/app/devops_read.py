"""Authenticated, read-only GitHub Actions and Azure DevOps discovery.

Profiles are operator-installed outside the API. Fixed HTTPS provider hosts,
credential references from the server environment, explicit scope and cost
attestation. No triggers, cancellations, downloads or paid operations.
"""

import base64
import http.client
import json
import os
import re
from pathlib import Path
from urllib.parse import quote

from .governance import fail, identifier


def profiles(tenant, project):
    path = os.getenv("FORGE_DEVOPS_PROFILES")
    if not path:
        return {}
    file = Path(path)
    if (
        file.is_symlink()
        or not file.is_file()
        or file.stat().st_size > 65536
        or file.stat().st_mode & 0o077
    ):
        fail(503, "DevOps profile file must be private and bounded")
    try:
        values = json.loads(file.read_text())
    except (OSError, ValueError):
        fail(503, "DevOps profiles unavailable")
    if not isinstance(values, list) or len(values) > 100:
        fail(503, "Invalid DevOps profiles")
    result = {}
    for p in values:
        if not isinstance(p, dict) or (p.get("tenant"), p.get("project")) != (
            tenant,
            project,
        ):
            continue
        expected = {
            "tenant",
            "project",
            "name",
            "provider",
            "organization",
            "repository",
            "credential_env",
            "zero_cost_verified",
        }
        if (
            set(p) != expected
            or p["provider"] not in ("github", "azure-devops")
            or p["zero_cost_verified"] is not True
        ):
            fail(503, "Invalid DevOps authorization profile")
        for field in ("name", "organization", "repository"):
            identifier(p[field])
        if not isinstance(p["credential_env"], str) or not re.fullmatch(
            r"FORGE_DEVOPS_SECRET_[A-Z0-9_]{1,64}", p["credential_env"]
        ):
            fail(503, "Invalid DevOps credential reference")
        if p["name"] in result:
            fail(503, "Duplicate DevOps authorization profile")
        result[p["name"]] = p
    return result


def get_json(host, path, headers):
    conn = http.client.HTTPSConnection(host, timeout=5)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            fail(502, "Provider denied read or returned an error")
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            fail(502, "Provider response exceeds allowed size")
        return json.loads(body)
    except (OSError, ValueError, http.client.HTTPException):
        fail(502, "DevOps provider unavailable or returned invalid data")
    finally:
        conn.close()


def bounded(data, key, fields):
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        fail(502, "Provider result missing required collection")
    result = []
    for item in data[key][:100]:
        if not isinstance(item, dict):
            fail(502, "Malformed provider record")
        row = {}
        for field in fields:
            value = item.get(field)
            if isinstance(value, str):
                row[field] = value[:256]
            elif type(value) in (int, bool) or value is None:
                row[field] = value
        result.append(row)
    return result


def discover(profile, kind, run_id=None):
    token = os.getenv(profile["credential_env"])
    if not token or len(token) > 4096 or "\r" in token or "\n" in token:
        fail(503, "Authorized DevOps credential is unavailable")
    organization = quote(profile["organization"], safe="")
    repo = quote(profile["repository"], safe="")
    if run_id is not None and (type(run_id) is not int or not 1 <= run_id <= 10**18):
        fail(422, "Invalid run identifier")
    if profile["provider"] == "github":
        host = "api.github.com"
        path = f"/repos/{organization}/{repo}/actions"
        headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "FORGE-read-only",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if kind == "workflows":
            suffix = "/workflows?per_page=100"
            key = "workflows"
            fields = ("id", "name", "state", "created_at", "updated_at")
        elif kind == "runs":
            suffix = "/runs?per_page=100"
            key = "workflow_runs"
            fields = (
                "id",
                "workflow_id",
                "status",
                "conclusion",
                "run_started_at",
                "updated_at",
                "head_sha",
            )
        elif kind == "artifacts" and run_id:
            suffix = f"/runs/{run_id}/artifacts?per_page=100"
            key = "artifacts"
            fields = (
                "id",
                "name",
                "size_in_bytes",
                "expired",
                "created_at",
                "expires_at",
                "digest",
            )
        else:
            fail(422, "Unsupported read-only operation")
    else:
        host = "dev.azure.com"
        path = f"/{organization}/{repo}/_apis"
        headers = {
            "Authorization": "Basic "
            + base64.b64encode((":" + token).encode()).decode(),
            "Accept": "application/json",
            "User-Agent": "FORGE-read-only",
        }
        if kind == "workflows":
            suffix = "/pipelines?api-version=7.1&$top=100"
            key = "value"
            fields = ("id", "name", "revision")
        elif kind == "runs":
            suffix = "/build/builds?api-version=7.1&$top=100"
            key = "value"
            fields = (
                "id",
                "buildNumber",
                "status",
                "result",
                "startTime",
                "finishTime",
                "sourceVersion",
            )
        elif kind == "artifacts" and run_id:
            suffix = f"/build/builds/{run_id}/artifacts?api-version=7.1"
            key = "value"
            fields = ("id", "name", "source")
        else:
            fail(422, "Unsupported read-only operation")
    data = get_json(host, path + suffix, headers)
    return {
        "provider": profile["provider"],
        "scope": profile["name"],
        "kind": kind,
        "items": bounded(data, key, fields),
        "limit": 100,
        "pagination": "first page only",
    }
