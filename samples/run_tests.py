#!/usr/bin/env python3
"""Check samples/test_vectors.txt. Each case must match OpenSSL and verify.py."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = Path(__file__).resolve().parent / "test_vectors.txt"
VERIFY = Path(__file__).resolve().parent / "verify.py"
SIGN = Path(__file__).resolve().parent / "sign.sh"

ORIGINAL = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
V101 = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
SECRETS = {"original": ORIGINAL, "v101": V101}


def parse_vectors(text: str) -> list[dict[str, str]]:
    cases: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if current:
                cases.append(current)
                current = {}
            continue
        if "=" not in line:
            raise SystemExit(f"bad vector line: {raw}")
        key, value = line.split("=", 1)
        current[key] = value
    if current:
        cases.append(current)
    return cases


def canonical(case: dict[str, str]) -> bytes:
    parts = [case["method"].upper(), case["path"], case["timestamp"], case["body"]]
    if case["signed_lines"] == "5":
        parts.append(case["version"])
    return "\n".join(parts).encode("utf-8")


def openssl_hmac(secret: str, message: bytes) -> str:
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-hmac", secret, "-hex"],
        input=message,
        capture_output=True,
        check=True,
    )
    return proc.stdout.decode("utf-8").strip().split()[-1]


def verify(case: dict[str, str], path: str, signature: str) -> str:
    command = [
        sys.executable,
        str(VERIFY),
        "--method",
        case["method"],
        "--host",
        case["host"],
        "--path",
        path,
        "--now",
        case["now"],
        "--body",
        case["body"],
    ]
    if case["timestamp"]:
        command.extend(["--timestamp", case["timestamp"]])
    if case["version"]:
        command.extend(["--version", case["version"]])
    if signature:
        command.extend(["--signature", signature])
    proc = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
    output = proc.stdout.strip()
    if not output:
        raise SystemExit(f"verify.py produced no output: {proc.stderr}")
    return output


def sign_sh(case: dict[str, str]) -> str:
    command = [
        "bash",
        str(SIGN),
        case["method"],
        case["client_path"],
        case["timestamp"],
        case["body"],
    ]
    if case["version"]:
        command.append(case["version"])
    proc = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        raise SystemExit(f"sign.sh failed: {proc.stderr}")
    return proc.stdout.strip()


def natural(version: str) -> tuple[str, str] | None:
    if version == "":
        return ("4", "original")
    if version == "1.0.0":
        return ("5", "original")
    if version == "1.0.1":
        return ("5", "v101")
    return None


def main() -> int:
    cases = parse_vectors(VECTORS.read_text(encoding="utf-8"))
    if len(cases) != 10:
        print(f"expected 10 cases, found {len(cases)}")
        return 1

    failed = 0
    for case in cases:
        number = case["id"]
        label = case["description"]
        problems: list[str] = []
        lines = case["signed_lines"]
        if lines in {"4", "5"}:
            digest = openssl_hmac(SECRETS[case["signed_secret"]], canonical(case))
            if digest != case["signature"]:
                problems.append(f"vector signature {case['signature']} != openssl {digest}")
        result = verify(case, case["path"], case["signature"])
        if result != case["expect"]:
            problems.append(f"verify {result} != {case['expect']}")
        if natural(case["version"]) == (lines, case["signed_secret"]):
            signed = sign_sh(case)
            if signed != case["signature"]:
                problems.append(f"sign.sh {signed} != {case['signature']}")
        if number == "2":
            unsorted = verify(case, case["client_path"], case["signature"])
            if unsorted != "BAD_SIGNATURE":
                problems.append(f"unsorted path verify {unsorted} != BAD_SIGNATURE")
        if problems:
            failed += 1
            print(f"FAIL {number} {label}")
            for problem in problems:
                print(f"  {problem}")
        else:
            print(f"PASS {number} {label} -> {case['expect']}")

    if failed:
        print(f"{failed} failed")
        return 1
    print("10 passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
