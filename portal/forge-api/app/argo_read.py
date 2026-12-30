"""Read-only Argo CD discovery via pinned operator-approved TLS endpoints."""

import os
import re
from pathlib import Path
from urllib.parse import quote

from .governance import fail, identifier
from .kube_read import fetch
from .release_sources import scoped


def profiles(tenant, project):
    return scoped(
        "FORGE_ARGO_PROFILES",
        tenant,
        project,
        {
            "host",
            "port",
            "ca_file",
            "credential_env",
            "argo_project",
            "applications",
            "git_sources",
            "zero_cost_verified",
        },
    )


def approved(profile):
    if (
        not isinstance(profile["host"], str)
        or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", profile["host"])
        or type(profile["port"]) is not int
        or not 1 <= profile["port"] <= 65535
        or not isinstance(profile["ca_file"], str)
        or not Path(profile["ca_file"]).is_absolute()
        or not Path(profile["ca_file"]).is_file()
        or Path(profile["ca_file"]).is_symlink()
        or not isinstance(profile["credential_env"], str)
        or not re.fullmatch(
            r"FORGE_ARGO_SECRET_[A-Z0-9_]{1,64}", profile["credential_env"]
        )
        or profile["zero_cost_verified"] is not True
    ):
        fail(503, "Invalid Argo authorization profile")
    identifier(profile["argo_project"])
    apps, sources = profile["applications"], profile["git_sources"]
    if (
        not isinstance(apps, list)
        or not 1 <= len(apps) <= 10
        or not isinstance(sources, list)
        or not 1 <= len(sources) <= 50
    ):
        fail(503, "Explicit Argo application and Git source allowlists required")
    for app in apps:
        identifier(app)
    for url in sources:
        if (
            not isinstance(url, str)
            or not re.fullmatch(
                r"https://[A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",
                url,
            )
            or len(url) > 250
        ):
            fail(503, "Approved credential-free HTTPS Git source required")
    return apps, sources


def discover(profile):
    apps, sources = approved(profile)
    if not os.getenv(profile["credential_env"]):
        fail(503, "Argo credential unavailable")
    rows = []
    for name in apps:
        data = fetch(
            profile,
            "/api/v1/applications/"
            + quote(name, safe="")
            + "?project="
            + quote(profile["argo_project"], safe=""),
        )
        if not isinstance(data, dict):
            fail(502, "Invalid Argo response")
        spec, meta, status = (
            data.get("spec", {}),
            data.get("metadata", {}),
            data.get("status", {}),
        )
        if (
            not all(isinstance(v, dict) for v in (spec, meta, status))
            or meta.get("name") != name
            or spec.get("project") != profile["argo_project"]
        ):
            fail(502, "Argo response outside approved scope")
        configured = spec.get("sources") or [spec.get("source")]
        if (
            not isinstance(configured, list)
            or not configured
            or len(configured) > 10
            or any(
                not isinstance(s, dict) or s.get("repoURL") not in sources
                for s in configured
            )
        ):
            fail(502, "Unapproved Git source")
        sync = status.get("sync", {})
        health = status.get("health", {})
        if not isinstance(sync, dict) or not isinstance(health, dict):
            fail(502, "Invalid Argo status")
        revision = sync.get("revision")
        rows.append(
            {
                "name": name,
                "project": profile["argo_project"],
                "sources": [s["repoURL"] for s in configured],
                "sync": sync.get("status")
                if sync.get("status") in {"Synced", "OutOfSync", "Unknown"}
                else "Unknown",
                "health": health.get("status")
                if health.get("status")
                in {
                    "Healthy",
                    "Progressing",
                    "Degraded",
                    "Suspended",
                    "Missing",
                    "Unknown",
                }
                else "Unknown",
                "revision": revision
                if isinstance(revision, str)
                and re.fullmatch(r"[a-f0-9]{40,64}", revision)
                else None,
            }
        )
    return {
        "profile": profile["name"],
        "applications": rows,
        "scope": "allowlisted Argo applications and repositories; no sync mutation",
    }
