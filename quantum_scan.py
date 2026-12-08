#!/usr/bin/env python3
"""
quantum_scan.py - tiny Quantum-Readiness Scanner (demo)

Connects to a website's HTTPS port, reads the TLS certificate (public info only)
and tells which parts are vulnerable to a future quantum computer.

Usage:
    python quantum_scan.py google.com
    python quantum_scan.py sbi.co.in pccoepune.org --csv results.csv
    python quantum_scan.py -f sites.txt --csv results.csv

Only reads what any browser can see. One request per site, with a delay.
"""
import argparse
import csv
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa


def classify_public_key(pub):
    """Return (name, risk, why) for the certificate's public key."""
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}", "HIGH", "Shor's algorithm breaks RSA"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECC-{pub.curve.name}", "HIGH", "Shor's algorithm breaks elliptic curves"
    if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return type(pub).__name__.replace("PublicKey", ""), "HIGH", "Elliptic-curve based, broken by Shor"
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}", "HIGH", "Shor's algorithm breaks DSA"
    return "Unknown", "UNKNOWN", "Could not classify key"


def classify_cipher(cipher_name, tls_version):
    """Return (risk, why) for the symmetric cipher in use (Grover's algorithm)."""
    name = cipher_name.upper()
    if "256" in name or "CHACHA20" in name:
        return "LOW", "256-bit symmetric key stays safe against Grover"
    if "128" in name:
        return "MEDIUM", "128-bit key is weakened by Grover; AES-256 preferred"
    return "UNKNOWN", "Could not classify cipher"


def scan(host, port=443, timeout=8):
    result = {"host": host, "status": "ok", "error": ""}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # we only want to READ the certificate
    ctx.verify_mode = ssl.CERT_NONE     # even expired/self-signed certs get inspected
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                result["tls_version"] = tls.version()
                cipher = tls.cipher()  # (name, protocol, bits)
                result["cipher"] = cipher[0]
    except Exception as exc:
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # e.g. a future PQC certificate this library can't parse
        result["status"] = "unparsed"
        result["error"] = f"Certificate not parsed ({type(exc).__name__}); possibly a new/PQC type"
        return result

    key_name, key_risk, key_why = classify_public_key(cert.public_key())
    cipher_risk, cipher_why = classify_cipher(result["cipher"], result["tls_version"])

    try:
        sig = cert.signature_algorithm_oid._name
    except Exception:
        sig = "unknown"

    expiry = cert.not_valid_after_utc
    days_left = (expiry - datetime.now(timezone.utc)).days

    result.update({
        "cert_key": key_name,
        "cert_key_risk": key_risk,
        "cert_key_reason": key_why,
        "signature_algorithm": sig,
        "cipher_risk": cipher_risk,
        "cipher_reason": cipher_why,
        "expires": expiry.strftime("%Y-%m-%d"),
        "days_left": days_left,
    })

    # Key exchange note: ECDHE/X25519 (used in almost all TLS) is also Shor-vulnerable.
    # Python's ssl module cannot tell us if a hybrid PQC group (X25519MLKEM768) was used,
    # so we report that honestly instead of guessing.
    result["key_exchange_note"] = (
        "Classical key exchange assumed (hybrid PQC detection needs OpenSSL 3.5+ tools)"
    )

    # Simple score: 0 = very ready, 100 = very exposed
    score = 0
    score += 60 if key_risk == "HIGH" else 20 if key_risk == "UNKNOWN" else 0
    score += 25  # classical key exchange assumed (harvest-now-decrypt-later)
    score += {"MEDIUM": 10, "LOW": 0}.get(cipher_risk, 5)
    score += 5 if result["tls_version"] in ("TLSv1", "TLSv1.1", "TLSv1.2") else 0
    result["quantum_risk_score"] = min(score, 100)
    result["overall"] = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
    result["suggestion"] = (
        "Plan hybrid key exchange (X25519+ML-KEM) and migrate to ML-DSA certificates when CAs support them"
        if key_risk == "HIGH" else "Review manually"
    )
    return result


def print_report(r):
    print("=" * 60)
    print(f"Host: {r['host']}")
    if r["status"] != "ok":
        print(f"  Status: {r['status']} - {r['error']}")
        return
    print(f"  TLS version        : {r['tls_version']}")
    print(f"  Cipher             : {r['cipher']}  [{r['cipher_risk']}] {r['cipher_reason']}")
    print(f"  Certificate key    : {r['cert_key']}  [{r['cert_key_risk']}] {r['cert_key_reason']}")
    print(f"  Signature algorithm: {r['signature_algorithm']}")
    print(f"  Cert expires       : {r['expires']} ({r['days_left']} days left)")
    print(f"  Note               : {r['key_exchange_note']}")
    print(f"  QUANTUM RISK SCORE : {r['quantum_risk_score']}/100  ({r['overall']})")
    print(f"  Suggestion         : {r['suggestion']}")


FIELDS = ["host", "status", "error", "tls_version", "cipher", "cipher_risk", "cert_key",
          "cert_key_risk", "signature_algorithm", "expires", "days_left",
          "quantum_risk_score", "overall"]


def main():
    ap = argparse.ArgumentParser(description="Tiny quantum-readiness TLS scanner")
    ap.add_argument("hosts", nargs="*", help="hostnames, e.g. example.com")
    ap.add_argument("-f", "--file", help="text file with one hostname per line")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between sites (be polite)")
    ap.add_argument("--csv", help="save results to this CSV file")
    args = ap.parse_args()

    hosts = list(args.hosts)
    if args.file:
        with open(args.file) as fh:
            hosts += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not hosts:
        ap.print_help()
        sys.exit(1)

    rows = []
    for i, h in enumerate(hosts):
        h = h.replace("https://", "").replace("http://", "").split("/")[0]
        r = scan(h, args.port)
        print_report(r)
        rows.append(r)
        if i < len(hosts) - 1:
            time.sleep(args.delay)

    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"\nSaved {len(rows)} rows to {args.csv}")


if __name__ == "__main__":
    main()