"""Read-only recommendations from a scoped, observed utilization window."""

from itertools import pairwise

from .governance import now


def recommend(evidence):
    cutoff = now() - 3600
    groups = {}
    for row in evidence["events"]:
        if row["kind"] != "metric" or not cutoff <= row["at"] <= now():
            continue
        group = groups.setdefault(row["service"], {})
        values = group.setdefault(row["metric"], {})
        # Conflicting samples cannot make utilization look artificially low.
        values[row["at"]] = max(values.get(row["at"], 0), row["value"])
    results = []
    for service, metrics in sorted(groups.items()):
        cpu, memory = metrics.get("cpu_pct", {}), metrics.get("memory_pct", {})
        stamps = sorted(cpu.keys() & memory.keys())
        if len(stamps) < 6 or stamps[-1] - stamps[0] < 300 or now() - stamps[-1] > 120:
            results.append({"service": service, "status": "insufficient_data"})
            continue
        if any(b - a > 120 for a, b in pairwise(stamps)):
            results.append({"service": service, "status": "insufficient_data"})
            continue
        # Use peak of ALL samples (not only paired observations).
        peak_cpu, peak_mem = max(cpu.values()), max(memory.values())
        low = peak_cpu < 30 and peak_mem < 40
        results.append(
            {
                "service": service,
                "status": "review_underutilization" if low else "retain",
                "paired_samples": len(stamps),
                "observed_seconds": stamps[-1] - stamps[0],
                "peak_cpu_pct": peak_cpu,
                "peak_memory_pct": peak_mem,
                "suggested_max_reduction_pct": 25 if low else 0,
                "unused": "not_established",
            }
        )
    return {
        "source_sha256": evidence["source_sha256"],
        "recommendations": results,
        "scope": "advisory from operator-approved source; not provider billing, unused-resource proof, or authorization to resize",
    }


def tradeoffs(evidence, service, monthly_cents):
    """Explicitly hypothetical linear-cost alternatives; never mutate capacity."""
    from .governance import fail, identifier

    identifier(service)
    if type(monthly_cents) is not int or not 0 <= monthly_cents <= 10**9:
        fail(422, "Invalid declared monthly cost in cents")
    rec = next(
        (r for r in recommend(evidence)["recommendations"] if r["service"] == service),
        None,
    )
    if not rec or rec["status"] == "insufficient_data":
        return {"service": service, "status": "insufficient_data", "options": []}
    request_samples = {}
    for event in evidence["events"]:
        if (
            event.get("service") == service
            and event.get("kind") == "metric"
            and event.get("metric") == "requests"
            and now() - 3600 <= event["at"] <= now()
        ):
            request_samples[event["at"]] = max(
                request_samples.get(event["at"], 0), event["value"]
            )
    stamps = sorted(request_samples)
    idle = (
        rec["status"] == "review_underutilization"
        and len(stamps) >= 6
        and stamps[-1] - stamps[0] >= 300
        and now() - stamps[-1] <= 120
        and all(b - a <= 120 for a, b in pairwise(stamps))
        and not any(request_samples.values())
    )
    choices = [
        {
            "capacity_pct": 100,
            "projected_monthly_cents": monthly_cents,
            "modeled_peak_cpu_pct": rec["peak_cpu_pct"],
            "modeled_peak_memory_pct": rec["peak_memory_pct"],
        }
    ]
    if rec["status"] == "review_underutilization":
        for pct in (90, 75):
            choices.append(
                {
                    "capacity_pct": pct,
                    "projected_monthly_cents": monthly_cents * pct // 100,
                    "modeled_peak_cpu_pct": round(rec["peak_cpu_pct"] * 100 / pct, 2),
                    "modeled_peak_memory_pct": round(
                        rec["peak_memory_pct"] * 100 / pct, 2
                    ),
                }
            )
    return {
        "service": service,
        "status": rec["status"],
        "zero_request_review_candidate": idle,
        "unused_proven": False,
        "source_sha256": evidence["source_sha256"],
        "options": choices,
        "scope": "operator-declared linear price and steady-load assumptions; not provider billing, guaranteed savings, or unused-resource proof",
    }
