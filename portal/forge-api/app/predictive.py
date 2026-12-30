"""Past-only rolling prediction and anomaly analysis of signed endpoint probes."""

import math
from statistics import median

from .governance import fail, identifier

WINDOW = 8
MIN_HISTORY = 5


def analyze(records, profile):
    identifier(profile)
    series = []
    failures = []
    for row in records:
        data = row["payload"]
        if data["profile"] != profile:
            continue
        t = data.get("observed_at")
        if type(t) not in (float, int) or not math.isfinite(t):
            fail(409, "Invalid observation timestamp")
        if not data["available"]:
            failures.append({"id": row["name"], "observed_at": t})
            continue
        value = data.get("latency_ms")
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            fail(409, "Invalid latency measurement")
        series.append((t, row["name"], float(value)))
    series.sort()
    failures.sort(key=lambda v: (v["observed_at"], v["id"]))
    series = series[-256:]
    forecasts, anomalies = [], []
    for i in range(MIN_HISTORY, len(series)):
        sample = series[i]
        history = series[max(0, i - WINDOW) : i]
        values = [r[2] for r in history]
        predicted = median(values)
        mad = median(abs(v - predicted) for v in values)
        threshold = max(20.0, 3 * 1.4826 * mad, predicted * 0.25)
        error = sample[2] - predicted
        forecasts.append(
            {
                "observation": sample[1],
                "observed_at": sample[0],
                "prediction_ms": predicted,
                "actual_ms": sample[2],
                "absolute_error_ms": abs(error),
                "training_ids": [r[1] for r in history],
            }
        )
        if error > threshold:
            anomalies.append(
                {
                    "observation": sample[1],
                    "excess_ms": error,
                    "threshold_ms": threshold,
                }
            )
    values = [r[2] for r in series[-WINDOW:]]
    prediction = None
    if len(values) >= MIN_HISTORY:
        estimate = median(values)
        errors = sorted(r["absolute_error_ms"] for r in forecasts)
        # Empirical past residual quantile, not a calibrated confidence interval.
        error90 = (
            errors[math.ceil(0.9 * len(errors)) - 1] if len(errors) >= 10 else None
        )
        prediction = {
            "next_successful_probe_latency_ms": estimate,
            "empirical_90pct_absolute_error_ms": error90,
            "training_ids": [r[1] for r in series[-WINDOW:]],
        }
    mae = (
        sum(r["absolute_error_ms"] for r in forecasts) / len(forecasts)
        if forecasts
        else None
    )
    recommendations = []
    if anomalies:
        recommendations.append(
            "Inspect endpoint latency and correlated service telemetry before changing capacity."
        )
    if failures:
        recommendations.append(
            "Investigate actual failed TLS probes; do not substitute successful latency forecasts for availability."
        )
    if not prediction:
        recommendations.append(
            "Collect at least five successful measurements before producing a forecast."
        )
    return {
        "profile": profile,
        "successful_samples": len(series),
        "failed_samples": len(failures),
        "recent_failures": failures[-50:],
        "status": "forecast_available" if prediction else "insufficient_data",
        "prediction": prediction,
        "walk_forward": forecasts,
        "mae_ms": mae,
        "anomalies": anomalies,
        "recommendations": recommendations,
        "scope": "Actual signed TLS probe latency only; not CPU, load, capacity or future availability. Successful samples only in forecasts; no automatic mutation. Empirical errors are not calibrated confidence.",
    }
