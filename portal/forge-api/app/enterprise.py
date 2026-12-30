"""Enterprise API. Missing configuration never enables operational access."""

import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field

from .governance import Governance
from .store import DB

router = APIRouter(prefix="/api/v1/enterprise")
DATA = Path(__file__).parent / "data"


@lru_cache(maxsize=1)
def configured(url, key):
    return Governance(DB(url), key)


def get_service():
    url, key = os.getenv("FORGE_DATABASE_URL"), os.getenv("FORGE_AUDIT_KEY")
    if not url or not key:
        raise HTTPException(
            503, "Operational database and audit key must be configured"
        )
    try:
        return configured(url, key)
    except Exception:  # noqa: BLE001 - infrastructure error details must not expose DSNs
        raise HTTPException(503, "Operational database unavailable") from None


def bearer(authorization: Annotated[str | None, Header()] = None):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")
    return authorization[7:]


Service = Annotated[Governance, Depends(get_service)]
Token = Annotated[str, Depends(bearer)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Step(Strict):
    password: str = Field(min_length=1, max_length=256)


class Budget(Strict):
    limit_cents: int = Field(ge=0, le=10**9)


class Proposal(Strict):
    environment: str = Field(max_length=32)
    action: str = Field(max_length=64)
    parameters: dict


class Transition(Strict):
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")


@router.get("/me")
def me(token: Token, service: Service):
    return service.me(token)


@router.post("/session/connect")
def connect_browser(token: Token, service: Service):
    return service.connect_browser(token)


@router.post("/session/disconnect")
def disconnect_browser(token: Token, service: Service):
    return service.disconnect_browser(token)


@router.post("/step-up")
def step_up(body: Step, token: Token, service: Service):
    return service.step_up(token, body.password)


@router.post("/identities/{identity_id}/revoke")
def revoke(identity_id: str, token: Token, service: Service):
    service.revoke(token, identity_id)
    return {"revoked": True}


@router.get("/budget")
def budget(token: Token, service: Service):
    return service.budget(token)


@router.put("/budget")
def set_budget(body: Budget, token: Token, service: Service):
    return service.budget(token, body.limit_cents)


@router.post("/plans", status_code=201)
def propose(body: Proposal, token: Token, service: Service):
    return service.propose(token, body.environment, body.action, body.parameters)


@router.post("/plans/{pid}/{verb}")
def transition(pid: str, verb: str, body: Transition, token: Token, service: Service):
    return service.transition(token, pid, verb, body.digest)


@router.get("/plans")
def plans(token: Token, service: Service):
    return service.list_rows(token, "plans")


@router.get("/catalog")
def catalog(token: Token, service: Service):
    return service.list_rows(token, "catalog")


@router.get("/audit")
def audit(token: Token, service: Service):
    return service.list_rows(token, "audit")


@router.get("/registry")
def registry(token: Token, service: Service):
    service.me(token)
    import json

    return json.loads((DATA / "registry.json").read_text())


def workspace():
    return HTMLResponse(
        (Path(__file__).parent / "static/index.html").read_text(),
        headers={
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )
