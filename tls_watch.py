#!/usr/bin/env python3
"""Defensive TLS certificate expiry & HTTP security-header posture monitor."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import socket
import ssl
import sys
import urllib.request
from typing import Dict, List

REQUIRED_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]


@dataclass
class EndpointPosture:
    host: str
    port: int
    tls_version: str
    days_remaining: int
    subject_cn: str
    missing_headers: List[str]
    grade: str


def grade_posture(days_remaining: int, tls_version: str, missing_headers: List[str]) -> str:
    if days_remaining <= 7 or tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        return "F"
    if days_remaining <= 21 or len(missing_headers) >= 4:
        return "C"
    if len(missing_headers) >= 2:
        return "B"
    return "A"


def inspect_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> EndpointPosture:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            tls_ver = ssock.version() or "UNKNOWN"

    not_after = cert.get("notAfter", "")
    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (exp_dt - datetime.now(timezone.utc)).days

    subject_cn = host
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                subject_cn = v

    headers_lower: Dict[str, str] = {}
    req = urllib.request.Request(f"https://{host}:{port}/", method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for k, v in resp.headers.items():
                headers_lower[k.lower()] = v
    except Exception:  # noqa: BLE001
        pass

    missing = [h for h in REQUIRED_HEADERS if h not in headers_lower]
    return EndpointPosture(
        host=host,
        port=port,
        tls_version=tls_ver,
        days_remaining=days_left,
        subject_cn=subject_cn,
        missing_headers=missing,
        grade=grade_posture(days_left, tls_ver, missing),
    )


def render_prometheus(results: List[EndpointPosture]) -> str:
    lines = [
        "# HELP tls_posture_cert_days_remaining Days until TLS leaf certificate expires.",
        "# TYPE tls_posture_cert_days_remaining gauge",
    ]
    for r in results:
        lines.append(f'tls_posture_cert_days_remaining{{host="{r.host}",tls="{r.tls_version}"}} {r.days_remaining}')
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Defensive TLS expiry & HTTP security header monitor for owned domains.")
    parser.add_argument("--host", action="append", required=True, help="Owned HTTPS hostname to inspect (repeatable)")
    parser.add_argument("--warn-days", type=int, default=21, help="Exit code 2 if cert expires within N days")
    parser.add_argument("--json-out", help="Optional JSON report path")
    parser.add_argument("--prom-out", help="Optional Prometheus textfile metrics output path")
    args = parser.parse_args()

    results = [inspect_endpoint(h) for h in args.host]
    expiring = False
    for r in results:
        if r.days_remaining <= args.warn_days or r.grade == "F":
            expiring = True
        print(
            f"[{r.grade}] {r.host:<28} TLS={r.tls_version:<8} "
            f"expires_in={r.days_remaining:>4}d missing_headers={len(r.missing_headers)}"
        )

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump([asdict(r) for r in results], fh, indent=2)
    if args.prom_out:
        with open(args.prom_out, "w", encoding="utf-8") as fh:
            fh.write(render_prometheus(results))
    return 2 if expiring else 0


if __name__ == "__main__":
    sys.exit(main())
