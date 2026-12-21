"""Loopback certificate lifecycle. No key material enters HTTP requests."""

import argparse
import ipaddress
import json
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def issue(directory):
    # Never overwrite the active keypair. Rotate into a new versioned directory.
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    with os.fdopen(
        os.open(directory / "key.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
        "wb",
    ) as output:
        output.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / "chain.pem").write_bytes(pem)
    (directory / "trust.pem").write_bytes(pem)


def metadata(directory):
    cert = x509.load_pem_x509_certificate((directory / "chain.pem").read_bytes())
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("Certificate outside validity period")
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if ipaddress.ip_address("127.0.0.1") not in names.get_values_for_type(
        x509.IPAddress
    ):
        raise ValueError("Loopback IP subject alternative name required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        directory / "chain.pem", directory / "key.pem", password=lambda: b""
    )
    return dict(
        issuer=cert.issuer.rfc4514_string(),
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        expires=cert.not_valid_after_utc.isoformat(),
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["issue", "inspect", "serve", "health"])
    parser.add_argument("--directory", type=Path, default=Path("tls/current"))
    parser.add_argument("--host", choices=["127.0.0.1", "0.0.0.0"], default="127.0.0.1")
    args = parser.parse_args()
    root = args.directory
    if args.action == "health":
        from urllib.request import build_opener, ProxyHandler, HTTPSHandler

        ctx = ssl.create_default_context(cafile=str(root / "trust.pem"))
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx))
        with opener.open("https://127.0.0.1:8080/api/v1/health", timeout=3) as response:
            if response.status != 200:
                raise SystemExit(1)
        return
    if args.action == "issue":
        issue(root)
    info = metadata(root)
    if args.action != "serve":
        print(json.dumps(info, indent=2))
        return
    import uvicorn

    os.environ["VG_ACTIVE_CERT"] = json.dumps(info)
    config = uvicorn.Config(
        "backend.main:app",
        host=args.host,
        port=8080,
        access_log=False,
        proxy_headers=False,
        ssl_certfile=str(root / "chain.pem"),
        ssl_keyfile=str(root / "key.pem"),
        ssl_ciphers="ECDHE+AESGCM:ECDHE+CHACHA20",
    )
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
