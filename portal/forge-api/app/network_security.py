"""Review firewall proposals and probe operator-approved TLS endpoints."""

import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import time
from pathlib import Path

from .governance import exact, fail, identifier


def validate_firewall(params):
    exact(params, {"rules"})
    if not isinstance(params["rules"], list) or not 1 <= len(params["rules"]) <= 64:
        fail(422, "Provide 1–64 explicit firewall rules")
    for rule in params["rules"]:
        exact(rule, {"direction", "cidr", "protocol", "from_port", "to_port"})
        if rule["direction"] not in ("ingress", "egress") or rule["protocol"] not in (
            "tcp",
            "udp",
        ):
            fail(422, "Unsupported firewall direction or protocol")
        if not isinstance(rule["cidr"], str):
            fail(422, "Canonical firewall CIDR required")
        try:
            ipaddress.ip_network(rule["cidr"], strict=True)
        except ValueError:
            fail(422, "Canonical firewall CIDR required")
        low, high = rule["from_port"], rule["to_port"]
        if (
            type(low) is not int
            or type(high) is not int
            or not 1 <= low <= high <= 65535
        ):
            fail(422, "Invalid firewall port range")
    return params


def evaluate_firewall(params):
    findings = []
    for i, rule in enumerate(validate_firewall(params)["rules"]):
        net = ipaddress.ip_network(rule["cidr"])
        if net.prefixlen == 0:
            findings.append({"rule": i, "reason": "unrestricted_" + rule["direction"]})
        if rule["to_port"] - rule["from_port"] >= 1024:
            findings.append({"rule": i, "reason": "broad_port_range"})
        if (
            rule["direction"] == "ingress"
            and net.prefixlen < (24 if net.version == 4 else 64)
            and any(
                rule["from_port"] <= p <= rule["to_port"]
                for p in (22, 5432, 6379, 6443, 9200)
            )
        ):
            findings.append({"rule": i, "reason": "broad_sensitive_service_ingress"})
    return {
        "allowed": not findings,
        "findings": findings,
        "scope": "submitted firewall configuration; not effective isolation evidence",
    }


def profiles(tenant, project):
    configured = os.getenv("FORGE_TLS_PROFILES")
    if not configured:
        return {}
    file = Path(configured)
    if (
        file.is_symlink()
        or not file.is_file()
        or file.stat().st_mode & 0o077
        or file.stat().st_size > 65536
    ):
        fail(503, "TLS profile file must be private and bounded")
    try:
        rows = json.loads(file.read_text())
    except (OSError, ValueError):
        fail(503, "TLS profiles unavailable")
    if not isinstance(rows, list) or len(rows) > 100:
        fail(503, "Invalid endpoint profile file")
    result = {}
    for profile in rows:
        if not isinstance(profile, dict) or (
            profile.get("tenant"),
            profile.get("project"),
        ) != (tenant, project):
            continue
        exact(
            profile,
            {
                "tenant",
                "project",
                "name",
                "host",
                "port",
                "ca_file",
                "zero_cost_verified",
            },
        )
        identifier(profile["name"])
        host, port = profile["host"], profile["port"]
        if (
            not isinstance(host, str)
            or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host)
            or type(port) is not int
            or not 1 <= port <= 65535
            or profile["zero_cost_verified"] is not True
        ):
            fail(503, "Invalid approved endpoint")
        ca = profile["ca_file"]
        if ca is not None and (
            not isinstance(ca, str)
            or not Path(ca).is_absolute()
            or not Path(ca).is_file()
            or Path(ca).is_symlink()
        ):
            fail(503, "Invalid trusted CA file")
        if profile["name"] in result:
            fail(503, "Duplicate endpoint profile")
        result[profile["name"]] = profile
    return result


def probe(profile):
    start = time.monotonic()
    context = ssl.create_default_context(cafile=profile["ca_file"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(
        profile["host"], profile["port"], context=context, timeout=5
    )
    try:
        connection.connect()
        sock = connection.sock
        cert = sock.getpeercert()
        fingerprint = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        version = sock.version()
        expiry = ssl.cert_time_to_seconds(cert["notAfter"])
        connection.request("GET", "/health", headers={"User-Agent": "FORGE-TLS-probe"})
        response = connection.getresponse()
        return {
            "profile": profile["name"],
            "verified": True,
            "tls_version": version,
            "certificate_sha256": fingerprint,
            "expires_at": expiry,
            "observed_at": time.time(),
            "http_status": response.status,
            "available": 200 <= response.status < 300,
            "latency_ms": round((time.monotonic() - start) * 1000, 3),
        }
    except ssl.SSLCertVerificationError:
        return {
            "profile": profile["name"],
            "verified": False,
            "available": False,
            "reason": "certificate_verification_failed",
            "observed_at": time.time(),
        }
    except (OSError, http.client.HTTPException):
        return {
            "profile": profile["name"],
            "verified": False,
            "available": False,
            "reason": "endpoint_unavailable",
            "observed_at": time.time(),
        }
    finally:
        connection.close()
