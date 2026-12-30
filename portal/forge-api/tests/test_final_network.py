import datetime
import ipaddress
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from app.network_security import evaluate_firewall, probe, validate_firewall
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException


@pytest.mark.parametrize(
    "direction,cidr,low,high,expected",
    [
        ("ingress", "0.0.0.0/0", 443, 443, "unrestricted_ingress"),
        ("egress", "0.0.0.0/0", 443, 443, "unrestricted_egress"),
        ("ingress", "::/0", 443, 443, "unrestricted_ingress"),
        ("egress", "::/0", 443, 443, "unrestricted_egress"),
        ("ingress", "10.0.0.0/8", 22, 22, "broad_sensitive_service_ingress"),
        ("ingress", "10.0.0.0/8", 5432, 5432, "broad_sensitive_service_ingress"),
        ("ingress", "2001:db8::/32", 6443, 6443, "broad_sensitive_service_ingress"),
        ("egress", "10.0.0.0/24", 1, 2000, "broad_port_range"),
        ("ingress", "10.0.0.0/24", 443, 443, None),
        ("ingress", "2001:db8::/64", 443, 443, None),
    ],
)
def test_firewall_decision(direction, cidr, low, high, expected):
    result = evaluate_firewall(
        {
            "rules": [
                {
                    "direction": direction,
                    "cidr": cidr,
                    "protocol": "tcp",
                    "from_port": low,
                    "to_port": high,
                }
            ]
        }
    )
    assert result["allowed"] == (expected is None)
    if expected:
        assert expected in [f["reason"] for f in result["findings"]]


@pytest.mark.parametrize(
    "field,value",
    [
        ("cidr", "10.0.0.1/24"),
        ("cidr", None),
        ("protocol", "any"),
        ("direction", "forward"),
        ("from_port", 0),
        ("to_port", 65536),
        ("from_port", True),
        ("from_port", 444),
        ("to_port", "443"),
    ],
)
def test_firewall_invalid_inputs(field, value):
    rule = {
        "direction": "ingress",
        "cidr": "10.0.0.0/24",
        "protocol": "tcp",
        "from_port": 443,
        "to_port": 443,
    }
    with pytest.raises(HTTPException):
        validate_firewall({"rules": [{**rule, field: value}]})


def test_real_tls_handshake_and_untrusted_certificate(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FORGE local test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    certificate = tmp_path / "cert.pem"
    private = tmp_path / "key.pem"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    private.chmod(0o600)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certificate, private)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        profile = {
            "name": "local",
            "host": "127.0.0.1",
            "port": server.server_port,
            "ca_file": str(certificate),
        }
        result = probe(profile)
        assert result["verified"] and result["available"]
        assert result["certificate_sha256"] == cert.fingerprint(hashes.SHA256()).hex()
        denied = probe({**profile, "ca_file": None})
        assert not denied["verified"] and not denied["available"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
