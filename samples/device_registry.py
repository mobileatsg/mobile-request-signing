"""Register a device public key and check later request signatures.

No web framework. A request with an install id is checked here. A request
without one, including a worker process, stays on the HMAC path in verify.py.

Play Integrity and App Attest are registration checks, and Play Integrity
runs again on a timer. verify_request does not call them.

The Apple and Google checkers in this file fail closed. They do not return
ok, and they do not ship a root certificate or a service-account key. Tests
use DevelopmentAttestation, which accepts only the literal token dev-ok, and
only when the registry is opened for development.
"""

from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from verify import (
    DECIMAL,
    ORIGINAL_DEFAULT,
    SKEW_MS,
    VERSION_101_DEFAULT,
    decide,
)

INTEGRITY_RECHECK_MS = 24 * 60 * 60 * 1000
CHALLENGE_TTL_MS = SKEW_MS
INSTALL_ID = re.compile(r"^[A-Za-z0-9._-]{8,128}$")
NONCE = re.compile(r"^[A-Za-z0-9._~-]{16,128}$")
# SubjectPublicKeyInfo prefix for a P-256 uncompressed point.
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)

MESSAGES = {
    "BAD_INSTALL": "The install id is not accepted.",
    "BAD_CHALLENGE": "The registration challenge is missing or already used.",
    "CHALLENGE_EXPIRED": "The registration challenge has expired.",
    "BAD_PUBLIC_KEY": "The public key is not a P-256 key.",
    "ALREADY_REGISTERED": "This install is already registered.",
    "ATTESTATION_FAILED": "The attestation was rejected.",
    "ATTESTATION_NOT_CONFIGURED": "Attestation credentials are not configured.",
    "UNKNOWN_INSTALL": "The install id is not registered.",
    "MISSING_TIMESTAMP": "X-Timestamp must be a decimal integer in milliseconds.",
    "TIMESTAMP_SKEW": "X-Timestamp is more than 300 seconds from the server clock.",
    "MISSING_NONCE": "X-Nonce is required.",
    "BAD_NONCE": "X-Nonce is not accepted.",
    "REPLAYED_NONCE": "X-Nonce was already used.",
    "MISSING_DEVICE_SIGNATURE": "X-Device-Signature is required.",
    "BAD_DEVICE_SIGNATURE": "X-Device-Signature does not match.",
}


def canonical_message(timestamp: str, nonce: str, body: str) -> bytes:
    return "\n".join([timestamp, nonce, body]).encode("utf-8")


def registration_hash(challenge: str, public_key: bytes) -> bytes:
    import hashlib

    return hashlib.sha256(challenge.encode("utf-8") + b"\x00" + public_key).digest()


@dataclass
class Install:
    public_key_pem: str
    platform: str
    registered_ms: int
    last_integrity_ms: int


class DevelopmentAttestation:
    """Test stand-in. Accepts the token dev-ok and nothing else."""

    def __init__(self) -> None:
        self.calls = 0

    def check(self, platform: str, challenge: str, public_key_pem: str, attestation: str) -> str:
        del challenge, public_key_pem
        self.calls += 1
        if platform not in {"ios", "android"}:
            return "ATTESTATION_FAILED"
        if attestation != "dev-ok":
            return "ATTESTATION_FAILED"
        return "ok"


class AppleAppAttest:
    """Registration check for an Apple attestation object.

    A complete check decodes the CBOR attestation, verifies the certificate
    chain to the App Attest root, and compares the nonce to
    registration_hash(challenge, public_key). This sample does not bundle
    that root. It returns ATTESTATION_NOT_CONFIGURED until both
    APP_ATTEST_ROOT_PEM and APP_ATTEST_APP_ID are set, and even then it does
    not return ok, because the chain check is not in this file.
    """

    def check(self, challenge: str, public_key_pem: str, attestation: str) -> str:
        del challenge, public_key_pem, attestation
        root = os.environ.get("APP_ATTEST_ROOT_PEM", "")
        app_id = os.environ.get("APP_ATTEST_APP_ID", "")
        if not root or not app_id:
            return "ATTESTATION_NOT_CONFIGURED"
        return "ATTESTATION_FAILED"


class PlayIntegrity:
    """Registration check, and the same check again on the timer.

    Google's decode URL is
    https://playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken
    The package name is PLAY_PACKAGE_NAME. The credential file is
    GOOGLE_APPLICATION_CREDENTIALS. Neither is committed here. This class
    does not call Google, and it does not return ok.
    """

    def check(self, challenge: str, public_key_pem: str, attestation: str) -> str:
        del challenge, public_key_pem, attestation
        package = os.environ.get("PLAY_PACKAGE_NAME", "")
        credentials = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
        if not package or not credentials:
            return "ATTESTATION_NOT_CONFIGURED"
        return "ATTESTATION_FAILED"


class SplitAttestation:
    def __init__(self, apple: AppleAppAttest, play: PlayIntegrity) -> None:
        self.apple = apple
        self.play = play
        self.calls = 0

    def check(self, platform: str, challenge: str, public_key_pem: str, attestation: str) -> str:
        self.calls += 1
        if platform == "ios":
            return self.apple.check(challenge, public_key_pem, attestation)
        if platform == "android":
            return self.play.check(challenge, public_key_pem, attestation)
        return "ATTESTATION_FAILED"


class DeviceRegistry:
    def __init__(self, attestation) -> None:
        self.attestation = attestation
        self.installs: dict[str, Install] = {}
        self.challenges: dict[str, int] = {}
        self.nonces: dict[tuple[str, str], int] = {}

    def issue_challenge(self, now_ms: int) -> str:
        import secrets

        self._purge(now_ms)
        token = secrets.token_urlsafe(32)
        self.challenges[token] = now_ms + CHALLENGE_TTL_MS
        return token

    def register(
        self,
        install_id: str,
        platform: str,
        public_key: str,
        attestation: str,
        challenge: str,
        now_ms: int,
    ) -> str:
        self._purge(now_ms)
        if INSTALL_ID.fullmatch(install_id) is None:
            return "BAD_INSTALL"
        if challenge not in self.challenges:
            return "BAD_CHALLENGE"
        if self.challenges[challenge] <= now_ms:
            return "CHALLENGE_EXPIRED"
        if install_id in self.installs:
            return "ALREADY_REGISTERED"
        try:
            public_key_pem = normalize_public_key(public_key)
        except ValueError:
            return "BAD_PUBLIC_KEY"
        result = self.attestation.check(platform, challenge, public_key_pem, attestation)
        if result != "ok":
            return result
        del self.challenges[challenge]
        self.installs[install_id] = Install(
            public_key_pem=public_key_pem,
            platform=platform,
            registered_ms=now_ms,
            last_integrity_ms=now_ms,
        )
        return "ok"

    def verify_request(
        self,
        install_id: str,
        timestamp: str | None,
        nonce: str | None,
        body: str,
        signature: str | None,
        now_ms: int,
    ) -> str:
        # No attestation call on this path.
        install = self.installs.get(install_id)
        if install is None:
            return "UNKNOWN_INSTALL"
        if timestamp is None or DECIMAL.fullmatch(timestamp) is None:
            return "MISSING_TIMESTAMP"
        if abs(now_ms - int(timestamp)) > SKEW_MS:
            return "TIMESTAMP_SKEW"
        if nonce is None or nonce == "":
            return "MISSING_NONCE"
        if NONCE.fullmatch(nonce) is None:
            return "BAD_NONCE"
        if signature is None or signature == "":
            return "MISSING_DEVICE_SIGNATURE"
        try:
            signature_der = base64.b64decode(signature, validate=True)
        except Exception:
            return "BAD_DEVICE_SIGNATURE"
        message = canonical_message(timestamp, nonce, body)
        if not verify_ecdsa(install.public_key_pem, message, signature_der):
            return "BAD_DEVICE_SIGNATURE"
        self._purge(now_ms)
        key = (install_id, nonce)
        if key in self.nonces:
            return "REPLAYED_NONCE"
        # Keep the nonce until the timestamp itself leaves the skew window,
        # or a future-dated request could be replayed after the nonce expires.
        self.nonces[key] = max(now_ms, int(timestamp)) + SKEW_MS + 1
        return "ok"

    def due_integrity_rechecks(self, now_ms: int) -> list[str]:
        due = []
        for install_id, install in self.installs.items():
            if now_ms - install.last_integrity_ms >= INTEGRITY_RECHECK_MS:
                due.append(install_id)
        return due

    def record_integrity_check(self, install_id: str, attestation: str, now_ms: int) -> str:
        install = self.installs.get(install_id)
        if install is None:
            return "UNKNOWN_INSTALL"
        result = self.attestation.check(install.platform, "", install.public_key_pem, attestation)
        if result != "ok":
            return result
        install.last_integrity_ms = now_ms
        return "ok"

    def _purge(self, now_ms: int) -> None:
        for key, until in list(self.challenges.items()):
            if until <= now_ms:
                del self.challenges[key]
        for key, until in list(self.nonces.items()):
            if until <= now_ms:
                del self.nonces[key]


def registry_for_environment(environment: str) -> DeviceRegistry:
    if environment == "development":
        return DeviceRegistry(DevelopmentAttestation())
    return DeviceRegistry(SplitAttestation(AppleAppAttest(), PlayIntegrity()))


def handle_request(
    registry: DeviceRegistry,
    *,
    method: str,
    host: str,
    path: str,
    timestamp: str | None,
    body: str,
    version: str | None,
    hmac_signature: str | None,
    install_id: str | None,
    nonce: str | None,
    device_signature: str | None,
    now_ms: int,
    environment: str,
    original_secret: str = ORIGINAL_DEFAULT,
    version_101_secret: str = VERSION_101_DEFAULT,
) -> str:
    if install_id:
        return registry.verify_request(
            install_id, timestamp, nonce, body, device_signature, now_ms
        )
    return decide(
        method=method,
        host=host,
        path=path,
        timestamp=timestamp,
        body=body,
        version=version,
        signature=hmac_signature,
        now_ms=now_ms,
        original_secret=original_secret,
        version_101_secret=version_101_secret,
        environment=environment,
    )


def normalize_public_key(material: str) -> str:
    text = material.strip()
    if "BEGIN PUBLIC KEY" in text:
        pem = text if text.endswith("\n") else text + "\n"
    else:
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception as error:
            raise ValueError("public key") from error
        if len(raw) == 65 and raw[0] == 0x04:
            spki = P256_SPKI_PREFIX + raw
        elif raw.startswith(b"\x30"):
            spki = raw
        else:
            raise ValueError("public key")
        pem = "-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki).decode("ascii") + "-----END PUBLIC KEY-----\n"
    if not public_key_reads(pem):
        raise ValueError("public key")
    return pem


def public_key_reads(pem: str) -> bool:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "pub.pem"
        path.write_text(pem, encoding="ascii")
        proc = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(path), "-noout", "-text"],
            capture_output=True,
        )
        if proc.returncode != 0:
            return False
        text = proc.stdout.decode("utf-8", "replace")
        return "prime256v1" in text or "P-256" in text


def verify_ecdsa(public_key_pem: str, message: bytes, signature_der: bytes) -> bool:
    with tempfile.TemporaryDirectory() as directory:
        directory_path = Path(directory)
        public_path = directory_path / "pub.pem"
        signature_path = directory_path / "sig.der"
        public_path.write_text(public_key_pem, encoding="ascii")
        signature_path.write_bytes(signature_der)
        proc = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(public_path),
                "-signature",
                str(signature_path),
            ],
            input=message,
            capture_output=True,
        )
        return proc.returncode == 0
