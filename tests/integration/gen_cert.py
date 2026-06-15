"""
Generate a self-signed TLS certificate + key for SentryGate integration tests.

Uses the `cryptography` Python library to mint a localhost certificate so the
gateway can initialise SSL. Falls back to the `openssl` CLI if `cryptography`
is not installed.

Usage:
    python gen_cert.py --out-dir certs
Produces:
    certs/cert.pem   (self-signed leaf, CN=localhost, SAN=localhost,127.0.0.1)
    certs/key.pem    (unencrypted PKCS#8 private key)
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
import subprocess
import sys


def gen_with_cryptography(cert_path: str, key_path: str) -> bool:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        return False

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SentryGate Test"),
        ]
    )

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.IPAddress(ipaddress.IPv6Address("::1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    print(f"[gen_cert] wrote {cert_path} and {key_path} (via cryptography)")
    return True


def gen_with_openssl(cert_path: str, key_path: str) -> bool:
    try:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=localhost/O=SentryGate Test",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
            ],
            check=True,
        )
        print(f"[gen_cert] wrote {cert_path} and {key_path} (via openssl)")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a self-signed TLS cert")
    parser.add_argument("--out-dir", default="certs")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    cert_path = os.path.join(args.out_dir, "cert.pem")
    key_path = os.path.join(args.out_dir, "key.pem")

    if gen_with_cryptography(cert_path, key_path):
        return 0
    if gen_with_openssl(cert_path, key_path):
        return 0

    print(
        "[gen_cert] ERROR: neither the 'cryptography' library nor the 'openssl' "
        "CLI is available to generate a certificate.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
