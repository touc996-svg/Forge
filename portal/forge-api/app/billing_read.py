"""Read-only Azure consumption usage details, scoped to approved subscription.

Other billable billing APIs are not called. No automatic ledger import.
"""

import http.client
import json
import os
import re
from datetime import date
from decimal import Decimal, InvalidOperation
from urllib.parse import urlencode

from .governance import canon, fail, now, sha
from .infra_runner import InfraError
from .release_sources import scoped


def profiles(tenant, project):
    return scoped(
        "FORGE_BILLING_PROFILES",
        tenant,
        project,
        {
            "subscription",
            "credential_env",
            "zero_cost_verified",
            "expires",
            "cost_evidence_digest",
        },
    )


def resolve(row, name, digest=None):
    p = profiles(row["tenant"], row["project"]).get(name)
    if not p and digest is None:
        fail(403, "No approved scoped provider profile")
    if not p or (digest and digest != sha(canon(p))):
        raise InfraError("Billing profile missing or changed")
    if (
        p["zero_cost_verified"] is not True
        or type(p["expires"]) is not int
        or not now() < p["expires"] <= now() + 86400
        or not re.fullmatch(r"[a-f0-9]{64}", str(p["cost_evidence_digest"]))
        or not re.fullmatch(
            r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
            str(p["subscription"]),
        )
        or not re.fullmatch(
            r"FORGE_BILLING_SECRET_[A-Z0-9_]{1,64}", str(p["credential_env"])
        )
    ):
        fail(
            403,
            "Billing read requires current zero-cost attestation and approved subscription",
        )
    return p


def interval(start, end):
    try:
        a, b = date.fromisoformat(start), date.fromisoformat(end)
        if not a < b <= date.today() or (b - a).days > 31:
            raise ValueError
    except (TypeError, ValueError):
        fail(422, "Billing window must be a past 1–31 day interval")
    return a.isoformat(), b.isoformat()


def fetch(profile, path):
    token = os.getenv(profile["credential_env"])
    if not token or len(token) > 8192 or "\r" in token or "\n" in token:
        raise InfraError("Azure billing credential unavailable")
    conn = http.client.HTTPSConnection("management.azure.com", timeout=8)
    try:
        conn.request(
            "GET",
            path,
            headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        )
        response = conn.getresponse()
        raw = response.read(2 * 1024 * 1024 + 1)
        if response.status != 200 or len(raw) > 2 * 1024 * 1024:
            raise InfraError("Billing read denied or oversized response")
        return json.loads(raw, parse_float=Decimal)
    except (OSError, ValueError, http.client.HTTPException):
        raise InfraError("Billing provider unavailable") from None
    finally:
        conn.close()


def discover(profile, start, end):
    start, end = interval(start, end)
    path = (
        "/subscriptions/"
        + profile["subscription"]
        + "/providers/Microsoft.Consumption/usageDetails?"
        + urlencode(
            {
                "api-version": "2023-05-01",
                "$filter": f"properties/usageStart ge '{start}' and properties/usageEnd le '{end}'",
                "$top": 100,
            }
        )
    )
    data = fetch(profile, path)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("value"), list)
        or len(data["value"]) > 100
    ):
        raise InfraError("Invalid billing response")
    rows = []
    for item in data["value"]:
        prop = item.get("properties", {})
        resource = prop.get("instanceId") or prop.get("resourceId")
        if not isinstance(resource, str) or not resource.lower().startswith(
            "/subscriptions/" + profile["subscription"] + "/"
        ):
            raise InfraError("Billing row outside approved subscription")
        currency = (
            prop.get("billingCurrency")
            or prop.get("billingCurrencyCode")
            or prop.get("currency")
        )
        try:
            amount = Decimal(
                str(prop.get("costInBillingCurrency", prop.get("pretaxCost")))
            )
            quantity = Decimal(str(prop.get("quantity", prop.get("usageQuantity"))))
            if (
                not amount.is_finite()
                or not quantity.is_finite()
                or not re.fullmatch("[A-Z]{3}", str(currency))
            ):
                raise ValueError
        except (InvalidOperation, ValueError):
            raise InfraError("Unrecognized billing amount or usage schema") from None
        rows.append(
            {
                "resource_digest": sha(resource),
                "cost": str(amount),
                "currency": currency,
                "quantity": str(quantity),
                "unit": str(prop.get("unitOfMeasure", "unknown"))[:80],
                "source_digest": sha(json.dumps(item, default=str, sort_keys=True)),
            }
        )
    return {
        "profile": profile["name"],
        "provider": "azure",
        "start": start,
        "end": end,
        "items": rows,
        "complete": not bool(data.get("nextLink")),
        "scope": "Azure usage details first bounded page; no automatic spend, no completeness claim when paginated",
    }
