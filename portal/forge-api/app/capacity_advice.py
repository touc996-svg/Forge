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
