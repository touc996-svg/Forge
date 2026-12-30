"""Bounded health-only load measurement against an approved loopback target."""

import http.client
import time
from concurrent.futures import ThreadPoolExecutor
from statistics import median
from threading import BoundedSemaphore

from .governance import fail
from .release_sources import scoped


def profiles(tenant, project):
    return scoped(
        "FORGE_LOAD_PROFILES", tenant, project, {"port", "zero_cost_verified"}
    )


_SLOT = BoundedSemaphore(1)


def measure(profile, count):
    if not _SLOT.acquire(blocking=False):
        fail(429, "Another local load measurement is active")
    try:
        return _measure(profile, count)
    finally:
        _SLOT.release()


def _measure(profile, count):
    if type(count) is not int or not 2 <= count <= 16:
        fail(422, "Two to sixteen requests per wave required")
    port = profile["port"]
    if (
        type(port) is not int
        or not 1 <= port <= 65535
        or profile["zero_cost_verified"] is not True
    ):
        fail(503, "Approved local load target required")

    def request():
        start = time.monotonic()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            c.request(
                "GET",
                "/health",
                headers={"User-Agent": "FORGE-bounded-load", "Connection": "close"},
            )
            response = c.getresponse()
            return (200 <= response.status < 300, (time.monotonic() - start) * 1000)
        except (OSError, http.client.HTTPException):
            return (False, (time.monotonic() - start) * 1000)
        finally:
            c.close()

    waves = []
    for concurrency in (1, min(4, count)):
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(lambda _: request(), range(count)))
        duration = max(time.monotonic() - start, 0.000001)
        success = sum(ok for ok, _ in results)
        waves.append(
            {
                "concurrency": concurrency,
                "requests": count,
                "successes": success,
                "failures": count - success,
                "median_ms": round(median(ms for _, ms in results), 3),
                "max_ms": round(max(ms for _, ms in results), 3),
                "successful_requests_per_second": round(success / duration, 3),
            }
        )
    return {
        "profile": profile["name"],
        "waves": waves,
        "scope": "actual loopback health request load; replica or autoscaler changes not established",
    }
