#!/usr/bin/env python3
"""Check one request. Prints ok or an error code. No web framework.

Check order when the request must be signed:

1. Unknown X-App-Version -> UNKNOWN_VERSION
2. Selected secret empty, and the server has no secrets:
   production -> HMAC_NOT_CONFIGURED
   development -> ok
3. Selected secret empty, development -> ok
4. Selected secret empty, production, another secret remains -> keep going,
   then BAD_SIGNATURE. Do not fall back to the other secret.
5. Missing or non-integer timestamp -> MISSING_TIMESTAMP
6. More than 300 seconds from --now -> TIMESTAMP_SKEW
7. Missing signature -> MISSING_SIGNATURE
8. Not 64 lowercase hex characters, or the HMAC does not match -> BAD_SIGNATURE

The HMAC is compared in constant time. The key is the UTF-8 secret.
The secret is not hex-decoded.

HMAC_SECRET and HMAC_SECRET_1_0_1 override the sample secrets when set,
including when set to an empty string. APP_ENV=development allows an
unsigned request when the selected secret is empty. The default is
production.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time

ORIGINAL_DEFAULT = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
VERSION_101_DEFAULT = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
SKEW_MS = 300_000
SIGNED_HOSTS = {"api.example.com"}
HEX_SIGNATURE = re.compile(r"[0-9a-f]{64}")
DECIMAL = re.compile(r"[0-9]+")

MESSAGES = {
    "MISSING_TIMESTAMP": "X-Timestamp must be a decimal integer in milliseconds.",
    "TIMESTAMP_SKEW": "X-Timestamp is more than 300 seconds from the server clock.",
    "MISSING_SIGNATURE": "X-Signature is required.",
    "BAD_SIGNATURE": "X-Signature does not match.",
    "UNKNOWN_VERSION": "X-App-Version is not accepted.",
    "HMAC_NOT_CONFIGURED": "The signing secret is not configured.",
}

STATUS = {
    "MISSING_TIMESTAMP": 401,
    "TIMESTAMP_SKEW": 401,
    "MISSING_SIGNATURE": 401,
    "BAD_SIGNATURE": 401,
    "UNKNOWN_VERSION": 401,
    "HMAC_NOT_CONFIGURED": 503,
}


def secret_from_env(name: str, default: str) -> str:
    if name in os.environ:
        return os.environ[name]
    return default


def normalize_host(host: str) -> str:
    value = host.strip().lower()
    if value.startswith("[") and "]" in value:
        return value
    if ":" in value:
        name, port = value.rsplit(":", 1)
        if port.isdigit():
            return name
    return value


def signature_required(method: str, host: str, path: str) -> bool:
    if normalize_host(host) not in SIGNED_HOSTS:
        return False
    if not path.startswith("/api/"):
        return False
    if method.upper() == "GET" and path == "/api/v1/health":
        return False
    return True


def canonical_string(method: str, path: str, timestamp: str, body: str, version: str | None) -> str:
    parts = [method.upper(), path, timestamp, body]
    if version is not None:
        parts.append(version)
    return "\n".join(parts)


def selected_secret(version: str | None, original: str, version_101: str) -> str | None:
    if version is None or version == "1.0.0":
        return original
    if version == "1.0.1":
        return version_101
    return None


def error_response(code: str) -> tuple[int, dict[str, str]]:
    return STATUS[code], {"error": code, "message": MESSAGES[code]}


def decide(
    method: str,
    host: str,
    path: str,
    timestamp: str | None,
    body: str,
    version: str | None,
    signature: str | None,
    now_ms: int,
    original_secret: str,
    version_101_secret: str,
    environment: str,
) -> str:
    if not signature_required(method, host, path):
        return "ok"

    secret = selected_secret(version, original_secret, version_101_secret)
    if secret is None:
        return "UNKNOWN_VERSION"

    development = environment == "development"
    if secret == "":
        none_configured = original_secret == "" and version_101_secret == ""
        if development:
            return "ok"
        if none_configured:
            return "HMAC_NOT_CONFIGURED"
        retired = True
    else:
        retired = False

    if timestamp is None or DECIMAL.fullmatch(timestamp) is None:
        return "MISSING_TIMESTAMP"
    delta = abs(now_ms - int(timestamp))
    if delta > SKEW_MS:
        return "TIMESTAMP_SKEW"
    if signature is None or signature == "":
        return "MISSING_SIGNATURE"
    if retired:
        return "BAD_SIGNATURE"

    message = canonical_string(method, path, timestamp, body, version)
    expected = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    if HEX_SIGNATURE.fullmatch(signature) is None:
        return "BAD_SIGNATURE"
    given = bytes.fromhex(signature)
    if hmac.compare_digest(expected, given):
        return "ok"
    return "BAD_SIGNATURE"


def parse_now(value: str | None) -> int:
    if value is None:
        return int(time.time() * 1000)
    if DECIMAL.fullmatch(value) is None:
        raise SystemExit("now must be a decimal integer in milliseconds")
    return int(value)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check one signed request.")
    parser.add_argument("--method", required=True)
    parser.add_argument("--host", default="api.example.com")
    parser.add_argument("--path", required=True)
    parser.add_argument("--timestamp", default=None)
    parser.add_argument("--body", default="")
    parser.add_argument("--version", default=None)
    parser.add_argument("--signature", default=None)
    parser.add_argument("--now", default=None)
    parser.add_argument("--env", default=os.environ.get("APP_ENV", "production"))
    parser.add_argument("--json", action="store_true", help="Print the HTTP status and JSON body.")
    args = parser.parse_args(argv)

    version = args.version if args.version else None
    result = decide(
        method=args.method,
        host=args.host,
        path=args.path,
        timestamp=args.timestamp,
        body=args.body,
        version=version,
        signature=args.signature,
        now_ms=parse_now(args.now),
        original_secret=secret_from_env("HMAC_SECRET", ORIGINAL_DEFAULT),
        version_101_secret=secret_from_env("HMAC_SECRET_1_0_1", VERSION_101_DEFAULT),
        environment=args.env,
    )
    if args.json and result != "ok":
        status, body = error_response(result)
        print(json.dumps({"status": status, "error": body["error"], "message": body["message"]}))
    else:
        print(result)
    return 0 if result == "ok" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
