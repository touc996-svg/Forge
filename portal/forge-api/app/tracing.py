"""Privacy-preserving OpenTelemetry request spans and correlated logs.

Only method/status/route template are recorded; no request URLs, bodies,
headers, query parameters, bearer credentials, or user-provided baggage.
Export is opt-in to a trusted server configuration (not user input).
"""

import json
import logging
import os
from urllib.parse import urlsplit

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

logger = logging.getLogger("forge.requests")


def provider(endpoint=None):
    result = TracerProvider(resource=Resource({"service.name": "forge-platform-api"}))
    if endpoint:
        url = urlsplit(endpoint)
        if (
            (
                url.scheme != "https"
                and not (url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"})
            )
            or not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
            or url.path != "/v1/traces"
        ):
            raise ValueError(
                "OTLP endpoint must be HTTPS or explicitly loopback HTTP, with /v1/traces"
            )
        result.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(endpoint=endpoint, timeout=3),
                max_queue_size=512,
                max_export_batch_size=128,
            )
        )
    return result


tracer_provider = provider(os.getenv("FORGE_OTLP_TRACES_ENDPOINT"))


class TraceHTTP:
    def __init__(self, app, tracer=None):
        self.app = app
        self.tracer = tracer or tracer_provider.get_tracer("forge.http")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/metrics":
            await self.app(scope, receive, send)
            return
        # Propagate only W3C traceparent, never application baggage or raw headers.
        carrier = {}
        for key, value in scope.get("headers", []):
            if key == b"traceparent" and len(value) <= 128:
                carrier["traceparent"] = value.decode("ascii", errors="ignore")
        context = TraceContextTextMapPropagator().extract(carrier=carrier)
        method = (
            scope["method"]
            if scope["method"]
            in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
            else "OTHER"
        )
        status = 500
        with self.tracer.start_as_current_span(
            "HTTP " + method,
            context=context,
            kind=trace.SpanKind.SERVER,
            record_exception=False,
            set_status_on_exception=False,
        ) as span:
            trace_id = f"{span.get_span_context().trace_id:032x}"

            async def capture(message):
                nonlocal status
                if message["type"] == "http.response.start":
                    status = message["status"]
                    message.setdefault("headers", []).append(
                        (b"x-forge-trace-id", trace_id.encode())
                    )
                await send(message)

            try:
                await self.app(scope, receive, capture)
            finally:
                route = getattr(scope.get("route"), "path", None)
                if not isinstance(route, str):
                    route = "unmatched"
                span.update_name(method + " " + route)
                span.set_attribute("http.request.method", method)
                span.set_attribute("http.route", route)
                span.set_attribute("http.response.status_code", status)
                if status >= 500:
                    span.set_status(Status(StatusCode.ERROR))
                if os.getenv("FORGE_REQUEST_LOGS") == "1":
                    logger.info(
                        json.dumps(
                            {
                                "event": "request.complete",
                                "trace_id": trace_id,
                                "method": method,
                                "route": route,
                                "status": status,
                            }
                        )
                    )
