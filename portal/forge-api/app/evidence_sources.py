"""Read-only local evidence files selected by the server, never by API paths.

Files must be private, bounded and dedicated to one tenant/project. Only
explicit typed fields are returned; arbitrary log bodies are never exported.
"""

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from statistics import median

from .governance import exact, fail, identifier, now
from .operations import integer

MAX_BYTES = 2 * 1024 * 1024
CODE = re.compile(r"[A-Z][A-Z0-9_]{0,31}$")
HEX = re.compile(r"[a-f0-9]{32}$")
EVENT_TYPES = {"log", "metric", "trace"}
METRICS = {"cpu_pct", "memory_pct", "latency_ms", "requests"}


def private_read(path, limit=MAX_BYTES):
    try:
        path = Path(path)
        if not path.is_absolute() or path.resolve() != path:
            raise ValueError()
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o077
                or info.st_size > limit
            ):
                raise ValueError()
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError()
        return data
    except (OSError, ValueError):
        fail(503, "Evidence source unavailable or not private and bounded")


def profiles(tenant, project):
    configured = os.getenv("FORGE_EVIDENCE_PROFILES")
    if not configured:
        return {}
    try:
        rows = json.loads(private_read(configured, 65536))
    except ValueError:
        fail(503, "Evidence profile invalid")
    if not isinstance(rows, list) or len(rows) > 100:
        fail(503, "Evidence profiles invalid")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or (row.get("tenant"), row.get("project")) != (
            tenant,
            project,
        ):
            continue
        exact(row, {"tenant", "project", "name", "path", "services"})
        name = identifier(row["name"])
        if (
            name in result
            or not isinstance(row["services"], list)
            or not 1 <= len(row["services"]) <= 50
        ):
            fail(503, "Evidence profile invalid")
        for service in row["services"]:
            identifier(service)
        result[name] = row
    return result


def observations(profile):
    data = private_read(profile["path"])
    if len(data.splitlines()) > 10000:
        fail(502, "Evidence record limit exceeded")
    rows = []
    try:
        for line in data.splitlines():
            if not line.strip():
                continue
            raw = json.loads(line)
            if (
                not isinstance(raw, dict)
                or raw.get("service") not in profile["services"]
            ):
                fail(502, "Evidence service outside authorized scope")
            if raw.get("kind") not in EVENT_TYPES:
                fail(502, "Unknown event type")
            ts = integer(raw.get("at"), 1, now() + 60)
            trace = raw.get("trace_id")
            if trace is not None and (
                not isinstance(trace, str) or not HEX.fullmatch(trace)
            ):
                fail(502, "Invalid trace identity")
            row = {
                "kind": raw["kind"],
                "service": raw["service"],
                "at": ts,
                "trace_id": trace,
            }
            if row["kind"] == "log":
                level, code = raw.get("level"), raw.get("code")
                if (
                    level not in {"info", "warning", "error"}
                    or not isinstance(code, str)
                    or not CODE.fullmatch(code)
                ):
                    fail(502, "Invalid structured log classification")
                row.update(level=level, code=code)
            elif row["kind"] == "metric":
                metric, value = raw.get("metric"), raw.get("value")
                if (
                    metric not in METRICS
                    or type(value) not in {int, float}
                    or not 0 <= value <= (100 if metric.endswith("_pct") else 10**9)
                ):
                    fail(502, "Invalid numeric metric")
                row.update(metric=metric, value=value)
            else:
                status = raw.get("status")
                if status not in {"ok", "error"}:
                    fail(502, "Invalid trace status")
                row.update(
                    status=status, duration_ms=integer(raw.get("duration_ms"), 0, 10**9)
                )
            rows.append(row)
    except (ValueError, TypeError):
        fail(502, "Invalid evidence record")
    return {
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "scope": "server-approved structured evidence file; source producer authenticity is not independently certified",
        "events": rows,
    }


def report(result, service=None, code=None, trace_id=None):
    rows = [
        row
        for row in result["events"]
        if (service is None or row["service"] == service)
        and (trace_id is None or row["trace_id"] == trace_id)
    ]
    logs = [
        row
        for row in rows
        if row["kind"] == "log" and (code is None or row["code"] == code)
    ]
    errors = {}
    for row in logs:
        if row["level"] == "error":
            key = (row["service"], row["code"])
            errors[key] = errors.get(key, 0) + 1
    groups = {}
    for row in rows:
        if row["kind"] == "metric":
            groups.setdefault((row["service"], row["metric"]), []).append(row)
    trends = []
    for (service_name, metric), samples in sorted(groups.items()):
        samples.sort(key=lambda r: r["at"])
        values = [row["value"] for row in samples]
        if len(values) >= 6 and len({row["at"] for row in samples}) >= 6:
            base, recent = median(values[:-3]), median(values[-3:])
            trends.append(
                {
                    "service": service_name,
                    "metric": metric,
                    "samples": len(values),
                    "baseline": base,
                    "recent": recent,
                    "increase_flag": recent > max(base * 1.5, base + 5),
                }
            )
    return {k: v for k, v in result.items() if k != "events"} | {
        "logs": logs[-200:],
        "metrics": [r for r in rows if r["kind"] == "metric"][-200:],
        "traces": [r for r in rows if r["kind"] == "trace"][-200:],
        "recurring_errors": [
            {"service": s, "code": c, "count": n}
            for (s, c), n in sorted(errors.items())
            if n >= 2
        ],
        "trends": trends,
        "matched_events": len(rows),
    }
