import pytest
from app.tracing import TraceHTTP, provider
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter


def test_actual_trace_context_and_secret_redaction():
    configured = provider()
    exporter = InMemorySpanExporter()
    configured.add_span_processor(SimpleSpanProcessor(exporter))
    local = FastAPI()

    @local.get("/health")
    def probe():
        return {"status": "healthy"}

    traced = TraceHTTP(local, configured.get_tracer("test"))
    with TestClient(traced) as client:
        response = client.get(
            "/health?secret=do-not-record",
            headers={
                "traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
                "baggage": "secret=hidden",
                "Authorization": "Bearer hidden",
            },
        )
        assert response.status_code == 200
        assert response.headers["x-forge-trace-id"] == "a" * 32
    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].context.trace_id == int("a" * 32, 16)
    assert spans[0].parent.span_id == int("b" * 16, 16)
    assert spans[0].attributes["http.response.status_code"] == 200
    assert "do-not-record" not in str(spans[0].attributes)
    assert "hidden" not in str(spans[0].attributes)
    configured.shutdown()


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com/v1/traces",
        "file:///tmp/x",
        "https://user:secret@example.com/v1/traces",
        "https://example.com/v1/traces?secret=1",
        "https://example.com/other",
    ],
)
def test_otlp_endpoint_fail_closed(endpoint):
    with pytest.raises(ValueError):
        provider(endpoint)


def test_real_otlp_http_export_to_disposable_receiver():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
        ExportTraceServiceRequest,
        ExportTraceServiceResponse,
    )

    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/v1/traces"
            message = ExportTraceServiceRequest.FromString(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            received.extend(
                span
                for resource in message.resource_spans
                for scope in resource.scope_spans
                for span in scope.spans
            )
            body = ExportTraceServiceResponse().SerializeToString()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    configured = provider(f"http://127.0.0.1:{server.server_port}/v1/traces")
    try:
        local = FastAPI()

        @local.get("/health")
        def health():
            return {"status": "ok"}

        with TestClient(TraceHTTP(local, configured.get_tracer("test"))) as client:
            assert (
                client.get(
                    "/health?secret=do-not-export",
                    headers={"traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01"},
                ).status_code
                == 200
            )
        assert configured.force_flush(timeout_millis=5000)
        assert len(received) == 1
        assert received[0].name == "GET /health"
        assert "do-not-export" not in str(received[0])
    finally:
        configured.shutdown()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
