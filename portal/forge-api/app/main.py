from datetime import UTC, datetime

from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(
    title="FORGE Platform API",
    description="Internal Developer Platform and DevSecOps Automation",
    version="0.1.0",
)


class PlatformStatus(BaseModel):
    platform: str
    version: str
    status: str
    timestamp: datetime


@app.get("/health", tags=["Platform"])
def health() -> dict[str, str]:
    return {"status": "healthy", "service": "forge-platform-api"}


@app.get("/ready", tags=["Platform"])
def readiness() -> dict[str, str]:
    return {"status": "ready", "service": "forge-platform-api"}


@app.get("/api/v1/platform", response_model=PlatformStatus, tags=["Platform"])
def platform_status() -> PlatformStatus:
    return PlatformStatus(
        platform="FORGE",
        version=app.version,
        status="operational",
        timestamp=datetime.now(UTC),
    )


# Legacy platform endpoints above remain unchanged.
from pathlib import Path

from fastapi.staticfiles import StaticFiles

from .enterprise import router, workspace

app.include_router(router)
app.mount(
    "/workspace-assets",
    StaticFiles(directory=Path(__file__).parent / "static"),
    name="workspace-assets",
)
app.add_api_route("/", workspace, methods=["GET"], include_in_schema=False)

# Reject oversized operational inputs before JSON parsing, including chunked bodies.
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    # Never reflect submitted secrets or raw validation inputs.
    return JSONResponse(
        status_code=422, content={"detail": "Invalid request body or parameters"}
    )


class BoundedEnterprise:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith(
            "/api/v1/enterprise"
        ):
            await self.app(scope, receive, send)
            return
        size = 0
        chunks = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > 400_000:
                await JSONResponse(
                    {"detail": "Request exceeds allowed size"}, status_code=413
                )(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {
                "type": "http.request",
                "body": b"".join(chunks),
                "more_body": False,
            }

        async def headers(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", []).extend(
                    [
                        (b"cache-control", b"no-store"),
                        (b"x-content-type-options", b"nosniff"),
                    ]
                )
            await send(message)

        await self.app(scope, replay, headers)


app.add_middleware(BoundedEnterprise)

from .infra_api import router as infra_router

app.include_router(infra_router)

from .operations_api import router as operations_router

app.include_router(operations_router)

from .telemetry import ObserveHTTP
from .telemetry import router as telemetry_router

app.include_router(telemetry_router)
app.add_middleware(ObserveHTTP)

from .tracing import TraceHTTP

app.add_middleware(TraceHTTP)
