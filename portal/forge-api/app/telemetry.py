"""Bounded actual HTTP instrumentation; no raw URLs, bodies or credentials."""

import hmac
import os
import threading
import time
from collections import defaultdict

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import PlainTextResponse

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
router = APIRouter()


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = defaultdict(lambda: [0, 0.0, [0] * len(BUCKETS)])
        self.active = 0
        self.started = time.time()

    def begin(self):
        with self.lock:
            self.active += 1

    def observe(self, method, status, seconds):
        method = method if method in METHODS else "OTHER"
        status = str(status // 100) + "xx" if 100 <= status <= 599 else "other"
        with self.lock:
            self.active -= 1
            entry = self.data[(method, status)]
            entry[0] += 1
            entry[1] += seconds
            for i, limit in enumerate(BUCKETS):
                entry[2][i] += int(seconds <= limit)

    def render(self):
        with self.lock:
            lines = [
                "# TYPE forge_http_requests_total counter",
                "# TYPE forge_http_request_duration_seconds histogram",
                "# TYPE forge_http_inflight gauge",
                "# TYPE forge_process_start_time_seconds gauge",
                f"forge_http_inflight {self.active}",
                f"forge_process_start_time_seconds {self.started}",
            ]
            for (method, status), (count, total, buckets) in sorted(self.data.items()):
                labels = f'method="{method}",status_class="{status}"'
                lines.append(f"forge_http_requests_total{{{labels}}} {count}")
                for bound, n in zip(BUCKETS, buckets, strict=True):
                    lines.append(
                        f'forge_http_request_duration_seconds_bucket{{{labels},le="{bound}"}} {n}'
                    )
                lines.append(
                    f'forge_http_request_duration_seconds_bucket{{{labels},le="+Inf"}} {count}'
                )
                lines.append(
                    f"forge_http_request_duration_seconds_count{{{labels}}} {count}"
                )
                lines.append(
                    f"forge_http_request_duration_seconds_sum{{{labels}}} {total}"
                )
            return "\n".join(lines) + "\n"


metrics = Metrics()


class ObserveHTTP:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/metrics":
            await self.app(scope, receive, send)
            return
        started = time.monotonic()
        status = 500
        metrics.begin()

        async def capture(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, capture)
        finally:
            metrics.observe(scope["method"], status, time.monotonic() - started)


@router.get("/metrics", include_in_schema=False)
def prometheus(authorization: str | None = Header(default=None)):
    secret = os.getenv("FORGE_METRICS_TOKEN")
    if not secret or len(secret) < 32:
        raise HTTPException(503, "Metrics collection is not configured")
    if not authorization or not hmac.compare_digest(
        authorization.encode(), ("Bearer " + secret).encode()
    ):
        raise HTTPException(401, "Metrics authentication required")
    return PlainTextResponse(
        metrics.render(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )
