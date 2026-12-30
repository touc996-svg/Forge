"""Approval-bound, append-only operational declarations and evidence.

Records supplied by a human are declarations, never independently observed
runtime evidence. No network calls or paid mutations are performed here.
"""

import hashlib
import hmac
import json
import re
import uuid
from collections import defaultdict
from statistics import median

from .governance import canon, exact, fail, identifier, now, scope, sha

KINDS = {
    "service",
    "slo",
    "cost",
    "incident",
    "finding",
    "environment",
    "runbook",
    "template",
    "deployment",
    "observation",
    "terraform-policy",
    "backup-policy",
    "control-mapping",
}
ACTIONS = {"operations." + kind for kind in KINDS - {"observation"}}
STAGES = {"development", "staging", "production"}
DIGEST = re.compile(r"^[a-f0-9]{64}$")


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        fail(422, "Integer outside supported range")
    return value


def choice(value, choices):
    if not isinstance(value, str) or value not in choices:
        fail(422, "Unsupported value")
    return value


def names(values, maximum=30):
    if not isinstance(values, list) or len(values) > maximum:
        fail(422, "Invalid identifier list")
    parsed = [identifier(value) for value in values]
    if len(set(parsed)) != len(parsed):
        fail(422, "Duplicate identifier")
    return sorted(parsed)


def validate(kind, params):
    exact(params, {"name", "base_version", "data"})
    identifier(params["name"])
    integer(params["base_version"], 0, 10**9)
    data = params["data"]
    if kind == "terraform-policy":
        from .terraform_policy import validate as validate_policy

        validate_policy(data)
    elif kind == "backup-policy":
        from .backup_policy import validate as validate_backup

        validate_backup(data)
    elif kind == "control-mapping":
        from .compliance_mapping import validate as validate_mapping

        validate_mapping(data)
    elif kind == "service":
        exact(data, {"owner", "dependencies", "documentation", "lifecycle"})
        identifier(data["owner"])
        names(data["dependencies"])
        if params["name"] in data["dependencies"]:
            fail(422, "A service cannot depend on itself")
        if (
            not isinstance(data["documentation"], str)
            or not re.fullmatch(
                r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?",
                data["documentation"],
            )
            or len(data["documentation"]) > 250
        ):
            fail(422, "A credential-free GitHub documentation URL is required")
        choice(data["lifecycle"], {"experimental", "active", "retired"})
    elif kind == "slo":
        exact(data, {"service", "target_ppm", "window_seconds", "minimum_requests"})
        identifier(data["service"])
        integer(data["target_ppm"], 900000, 999999)
        integer(data["window_seconds"], 3600, 30 * 86400)
        integer(data["minimum_requests"], 1, 10**7)
    elif kind == "cost":
        exact(
            data,
            {"environment", "owner", "provider", "period", "cents", "source_digest"},
        )
        choice(data["environment"], STAGES)
        identifier(data["owner"])
        choice(data["provider"], {"aws", "azure", "gcp", "local"})
        integer(data["cents"], 0, 10**12)
        if not isinstance(data["period"], str) or not re.fullmatch(
            r"20[0-9]{2}-(0[1-9]|1[0-2])", data["period"]
        ):
            fail(422, "Use a YYYY-MM billing period")
        if not isinstance(data["source_digest"], str) or not DIGEST.fullmatch(
            data["source_digest"]
        ):
            fail(422, "Source SHA-256 required")
        if params["base_version"] != 0:
            fail(
                422,
                "Cost records are immutable; corrections require a separate reviewed process",
            )
    elif kind == "incident":
        exact(data, {"service", "severity", "state", "evidence"})
        identifier(data["service"])
        choice(data["severity"], {"low", "medium", "high", "critical"})
        choice(data["state"], {"open", "investigating", "resolved"})
        names(data["evidence"])
        if data["state"] == "resolved" and not data["evidence"]:
            fail(422, "Resolution requires an evidence reference")
    elif kind == "finding":
        exact(data, {"owner", "control", "severity", "state", "evidence"})
        identifier(data["owner"])
        identifier(data["control"])
        choice(data["severity"], {"low", "medium", "high", "critical"})
        choice(data["state"], {"open", "fixed", "accepted"})
        names(data["evidence"])
        if data["state"] != "open" and not data["evidence"]:
            fail(422, "Closing a finding requires evidence references")
    elif kind == "environment":
        exact(data, {"service", "environment", "image_digest", "replicas"})
        identifier(data["service"])
        choice(data["environment"], STAGES)
        if (
            not isinstance(data["image_digest"], str)
            or not re.fullmatch(
                r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}", data["image_digest"]
            )
            or len(data["image_digest"]) > 250
        ):
            fail(422, "A digest-pinned image is required")
        integer(data["replicas"], 1, 20)
    elif kind == "deployment":
        exact(
            data,
            {
                "service",
                "environment",
                "deployed",
                "committed",
                "status",
                "recovered",
                "rework",
                "source_digest",
            },
        )
        identifier(data["service"])
        choice(data["environment"], STAGES)
        choice(data["status"], {"success", "failed"})
        integer(data["deployed"], 1, now() + 60)
        if data["committed"] is not None:
            integer(data["committed"], 1, data["deployed"])
        if data["recovered"] is not None:
            if data["status"] != "failed":
                fail(422, "Only failed deployments have a recovery timestamp")
            integer(data["recovered"], data["deployed"], now() + 60)
        if data["rework"] is not None and type(data["rework"]) is not bool:
            fail(422, "Rework classification must be boolean or unknown")
        if not isinstance(data["source_digest"], str) or not DIGEST.fullmatch(
            data["source_digest"]
        ):
            fail(422, "Source digest required")
        if params["base_version"] != 0:
            fail(422, "Deployment receipt imports are immutable")
    elif kind == "template":
        exact(data, {"template", "revision"})
        choice(data["template"], {"python-api"})
        integer(data["revision"], 1, 1)
    elif kind == "runbook":
        exact(data, {"steps"})
        if not isinstance(data["steps"], list) or not 1 <= len(data["steps"]) <= 10:
            fail(422, "Runbooks require 1–10 steps")
        from .governance import validate as validate_action

        for step in data["steps"]:
            exact(step, {"action", "parameters"})
            choice(step["action"], {"network.check", "policy.workload"})
            validate_action(step["action"], step["parameters"])
    else:
        fail(422, "Unknown operational record")
    return params


def sign(key, row):
    unsigned = {k: v for k, v in row.items() if k != "signature"}
    return hmac.new(key, canon(unsigned).encode(), hashlib.sha256).hexdigest()


def checked(key, row):
    if (
        not hmac.compare_digest(row["signature"], sign(key, row))
        or sha(row["payload"]) != row["digest"]
    ):
        fail(409, "Operational record integrity failed")
    return {**row, "payload": json.loads(row["payload"])}


def latest(tx, actor, kind, name):
    return tx.one(
        "SELECT * FROM operations_records WHERE tenant=? AND project=? AND kind=? AND name=? ORDER BY version DESC LIMIT 1",
        (*scope(actor), kind, name),
    )


def write(tx, actor, key, kind, params):
    validate(kind, params)
    previous = latest(tx, actor, kind, params["name"])
    base = previous["version"] if previous else 0
    if previous:
        checked(key, previous)
    if params["base_version"] != base:
        fail(409, "Stale operational record revision")
    if kind == "terraform-policy" and tx.one(
        "SELECT id FROM infra_jobs WHERE tenant=? AND project=? AND workspace=? AND action IN ('terraform.apply','terraform.remediate') AND status='running'",
        (*scope(actor), params["name"]),
    ):
        fail(409, "Cannot revise policy while a workspace apply is running")
    if kind == "control-mapping":
        from .compliance_mapping import check_references

        check_references(tx, actor, key, params["data"])
    # Serialize policy revisions against restore jobs from this source workspace.
    if kind == "backup-policy" and tx.one(
        "SELECT r.id FROM infra_jobs r JOIN infra_jobs b ON r.source_id=b.id WHERE r.tenant=? AND r.project=? AND b.tenant=r.tenant AND b.project=r.project AND b.workspace=? AND r.action='terraform.restore' AND r.status='running'",
        (*scope(actor), params["name"]),
    ):
        fail(409, "Cannot revise retention during an active restore")
    if kind == "service":
        existing = tx.one(
            "SELECT id FROM catalog WHERE tenant=? AND project=? AND name=?",
            (*scope(actor), params["name"]),
        )
        if not existing:
            fail(404, "Register service in catalog first")
        for dependency in params["data"]["dependencies"]:
            if not tx.one(
                "SELECT id FROM catalog WHERE tenant=? AND project=? AND name=?",
                (*scope(actor), dependency),
            ):
                fail(422, "Dependency not registered in scoped catalog")
    if kind in {"slo", "environment", "incident", "deployment"} and not tx.one(
        "SELECT id FROM catalog WHERE tenant=? AND project=? AND name=?",
        (*scope(actor), params["data"]["service"]),
    ):
        fail(404, "Service not registered in scoped catalog")
    if kind == "environment" and params["data"]["environment"] == "production":
        fail(403, "Production declarations require a separate deployment gate")
    if kind in {"cost", "deployment"}:
        # Prevent duplicate ingestion of the same source record under a new name.
        for row in rows(tx, actor, key, kind):
            if row["payload"]["source_digest"] == params["data"]["source_digest"]:
                fail(409, "Source already recorded")
    payload = canon(params["data"])
    row = {
        "tenant": actor["tenant"],
        "project": actor["project"],
        "kind": kind,
        "name": params["name"],
        "version": base + 1,
        "payload": payload,
        "digest": sha(payload),
        "actor": actor["id"],
        "created": now(),
    }
    row["signature"] = sign(key, row)
    tx.execute(
        "INSERT INTO operations_records(tenant,project,kind,name,version,payload,digest,actor,created,signature) VALUES(?,?,?,?,?,?,?,?,?,?)",
        tuple(row.values()),
    )
    return checked(key, row)


def rows(tx, actor, key, kind, history=False):
    choice(kind, KINDS)
    # Explicit scope remains mandatory even on SQLite.
    found = tx.all(
        "SELECT * FROM operations_records WHERE tenant=? AND project=? AND kind=? ORDER BY name,version DESC LIMIT 10001",
        (*scope(actor), kind),
    )
    if len(found) > 10000:
        fail(409, "Record retention limit exceeded")
    result, seen = [], set()
    for row in found:
        checked_row = checked(key, row)
        if history or row["name"] not in seen:
            result.append(checked_row)
        seen.add(row["name"])
    return result


def cost_report(records):
    totals = defaultdict(int)
    allocations = defaultdict(int)
    monthly = defaultdict(int)
    for row in records:
        data = row["payload"]
        cents = data["cents"]
        totals[data["provider"]] += cents
        allocations[(data["environment"], data["owner"])] += cents
        monthly[data["period"]] += cents
    anomalies = []
    for period in sorted(monthly):
        before = [monthly[p] for p in sorted(monthly) if p < period][-3:]
        if len(before) == 3:
            baseline = median(before)
            if monthly[period] > max(baseline * 1.5, baseline + 100):
                anomalies.append(
                    {
                        "period": period,
                        "cents": monthly[period],
                        "baseline_cents": baseline,
                    }
                )
    return {
        "source": "approved imported billing records; not live-provider verified",
        "total_cents": sum(totals.values()),
        "providers": dict(totals),
        "allocation": [
            {"environment": k[0], "owner": k[1], "cents": v}
            for k, v in sorted(allocations.items())
        ],
        "monthly": dict(sorted(monthly.items())),
        "anomalies": anomalies,
        "source_digests": [r["payload"]["source_digest"] for r in records],
    }


def reliability(total, failed, target_ppm, minimum):
    for value in (total, failed, minimum):
        if type(value) is not int or value < 0:
            raise ValueError("Invalid observation count")
    if failed > total or not 0 < target_ppm < 1_000_000 or minimum < 1:
        raise ValueError("Invalid SLO parameters")
    if total < minimum:
        return {
            "status": "insufficient_data",
            "requests": total,
            "failed": failed,
            "release_allowed": False,
        }
    allowed = total * (1_000_000 - target_ppm) / 1_000_000
    return {
        "status": "healthy" if failed <= allowed else "breached",
        "requests": total,
        "failed": failed,
        "availability": (total - failed) / total,
        "budget_consumed": failed / allowed,
        "release_allowed": failed <= allowed,
    }


def dora(deployments, start, end):
    """DORA from immutable observed receipts; all times UTC Unix seconds.
    Unknown data stays null rather than creating a perfect result.
    """
    if type(start) is not int or type(end) is not int or end <= start:
        raise ValueError("Invalid interval")
    selected = [r for r in deployments if start <= r["deployed"] < end]
    failed = [r for r in selected if r["status"] == "failed"]
    leads = [
        r["deployed"] - r["committed"]
        for r in selected
        if r.get("committed") is not None and r["committed"] <= r["deployed"]
    ]
    recovered = [
        r["recovered"] - r["deployed"]
        for r in failed
        if r.get("recovered") is not None and r["recovered"] >= r["deployed"]
    ]
    reworks = [r for r in selected if r.get("rework") is True]
    return {
        "deployments": len(selected),
        "deployments_per_day": len(selected) * 86400 / (end - start),
        "median_lead_seconds": median(leads) if leads else None,
        "median_failed_recovery_seconds": median(recovered) if recovered else None,
        "change_failure_rate": len(failed) / len(selected) if selected else None,
        "deployment_rework_rate": len(reworks) / len(selected)
        if selected and all(type(r.get("rework")) is bool for r in selected)
        else None,
        "samples": {"lead": len(leads), "recovery": len(recovered)},
    }


def validate_runbook_reference(params):
    exact(params, {"name", "version", "digest"})
    identifier(params["name"])
    integer(params["version"], 1, 10**9)
    if not isinstance(params["digest"], str) or not DIGEST.fullmatch(params["digest"]):
        fail(422, "Runbook digest required")
    return params


def get_version(tx, actor, key, kind, name, version):
    choice(kind, KINDS)
    identifier(name)
    integer(version, 1, 10**9)
    row = tx.one(
        "SELECT * FROM operations_records WHERE tenant=? AND project=? AND kind=? AND name=? AND version=?",
        (*scope(actor), kind, name, version),
    )
    if not row:
        fail(404, "Scoped record version not found")
    return checked(key, row)


def execute_runbook(tx, actor, key, params, plan):
    from .governance import effect
    from .governance import validate as validate_action

    validate_runbook_reference(params)
    row = get_version(tx, actor, key, "runbook", params["name"], params["version"])
    if not hmac.compare_digest(row["digest"], params["digest"]):
        fail(409, "Reviewed runbook digest does not match")
    data = row["payload"]
    validate(
        "runbook",
        {"name": row["name"], "base_version": row["version"] - 1, "data": data},
    )
    receipts = []
    for step in data["steps"]:
        result = effect(
            tx,
            actor,
            {**plan, "action": step["action"]},
            validate_action(step["action"], step["parameters"]),
            key,
        )
        receipts.append({"action": step["action"], "result": result})
        if result.get("allowed") is False or result.get("valid") is False:
            return {
                "status": "blocked",
                "runbook_digest": row["digest"],
                "steps": receipts,
                "scope": "local policy checks only",
            }
    return {
        "status": "passed",
        "runbook_digest": row["digest"],
        "steps": receipts,
        "scope": "local policy checks only",
    }


def record_probe(tx, actor, key, result):
    """Only called by the server after an actual configured TLS probe."""
    name = "probe-" + uuid.uuid4().hex
    payload = canon(result)
    row = {
        "tenant": actor["tenant"],
        "project": actor["project"],
        "kind": "observation",
        "name": name,
        "version": 1,
        "payload": payload,
        "digest": sha(payload),
        "actor": actor["id"],
        "created": now(),
    }
    row["signature"] = sign(key, row)
    tx.execute(
        "INSERT INTO operations_records(tenant,project,kind,name,version,payload,digest,actor,created,signature) VALUES(?,?,?,?,?,?,?,?,?,?)",
        tuple(row.values()),
    )
    return checked(key, row)


def slo_report(definition, observations, at):
    data = definition["payload"]
    relevant = [
        row
        for row in observations
        if row["payload"]["profile"] == data["service"]
        and at - data["window_seconds"] <= row["payload"]["observed_at"] <= at
    ]
    failures = sum(not row["payload"]["available"] for row in relevant)
    result = reliability(
        len(relevant), failures, data["target_ppm"], data["minimum_requests"]
    )
    result.update(
        {
            "scope": "actual approved endpoint probes, not application request availability",
            "source_ids": [row["name"] for row in relevant],
            "observed_at": at,
            "slo": definition["name"],
            "last_observation": max(
                (row["payload"]["observed_at"] for row in relevant), default=None
            ),
        }
    )
    return result


def incident_context(incident, observations):
    data = incident["payload"]
    candidates = [
        row for row in observations if row["payload"]["profile"] == data["service"]
    ]
    candidates.sort(key=lambda x: x["payload"]["observed_at"], reverse=True)
    candidates = candidates[:100]
    groups = defaultdict(list)
    for row in candidates:
        result = row["payload"]
        if not result["available"]:
            reason = result.get("reason") or "http_error"
            groups[reason].append(row["name"])
    hypotheses = []
    recommendations = {
        "certificate_verification_failed": "Inspect certificate chain, hostname and expiry using the approved TLS profile.",
        "endpoint_unavailable": "Check service listener, process health and network path; do not automatically restart.",
        "http_error": "Inspect the matching service request logs and recent approved deployments.",
    }
    for reason, ids in sorted(groups.items(), key=lambda x: -len(x[1])):
        hypotheses.append(
            {
                "hypothesis": reason,
                "supporting_observations": ids,
                "confidence": "observed symptom; root cause not established",
                "next_step": recommendations.get(
                    reason, "Inspect approved service telemetry."
                ),
            }
        )
    return {
        "incident": incident["name"],
        "service": data["service"],
        "observations": len(candidates),
        "failed": sum(not row["payload"]["available"] for row in candidates),
        "hypotheses": hypotheses,
        "source_ids": [row["name"] for row in candidates],
        "limitations": "Rules-based correlation of TLS probe results only; no causal inference or automatic mutation.",
    }
