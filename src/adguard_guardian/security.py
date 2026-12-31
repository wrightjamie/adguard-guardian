"""Security helpers: password hashing, Fernet encryption at rest, session signing, API keys."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """Hash a password using stdlib scrypt with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Verify a password against a stored ``scrypt$<salt>$<hash>`` value."""
    try:
        scheme, salt_hex, hash_hex = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=len(expected),
    )
    return secrets.compare_digest(actual, expected)


def generate_api_key() -> str:
    """Generate a high-entropy Home Assistant Bearer API key."""
    return "agg_" + secrets.token_urlsafe(32)


class SecretBox:
    """Handles symmetric encryption at rest (Fernet) and HMAC-signed session cookies."""

    def __init__(self, data_dir: Path, master_key_env: str = "") -> None:
        self.data_dir = Path(data_dir)
        self._key = self._load_or_create_key(master_key_env.strip())
        self._fernet = Fernet(self._key)
        # Derive a separate key for session HMAC signing
        self._session_key = hashlib.sha256(b"guardian-session:" + self._key).digest()

    def _load_or_create_key(self, master_key_env: str) -> bytes:
        if master_key_env:
            derived = hashlib.sha256(master_key_env.encode("utf-8")).digest()
            return base64.urlsafe_b64encode(derived)

        self.data_dir.mkdir(parents=True, exist_ok=True)
        key_file = self.data_dir / ".master.key"
        if key_file.is_file():
            raw = key_file.read_bytes().strip()
            if raw:
                return raw

        generated = Fernet.generate_key()
        fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, generated)
        finally:
            os.close(fd)
        return generated

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return ""

    def sign_session(self, username: str, ttl_seconds: int = 7 * 86400) -> str:
        """Return a signed session token ``<b64url-payload>.<b64url-sig>``."""
        payload = {"sub": username, "exp": int(time.time()) + ttl_seconds}
        encoded = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=")
        sig = hmac.new(self._session_key, encoded, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
        return f"{encoded.decode('ascii')}.{sig_b64.decode('ascii')}"

    def verify_session(self, token: str | None) -> str | None:
        """Validate token signature and expiry; return username or ``None``."""
        if not token or "." not in token:
            return None
        encoded_str, sig_str = token.split(".", 1)
        encoded = encoded_str.encode("ascii", errors="ignore")
        expected_sig = base64.urlsafe_b64encode(
            hmac.new(self._session_key, encoded, hashlib.sha256).digest()
        ).rstrip(b"=")
        if not hmac.compare_digest(expected_sig, sig_str.encode("ascii", errors="ignore")):
            return None

        padded = encoded_str + "=" * (-len(encoded_str) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None

        if not isinstance(payload, dict):
            return None
        exp = payload.get("exp")
        sub = payload.get("sub")
        if not isinstance(exp, int) or exp < int(time.time()):
            return None
        if not isinstance(sub, str) or not sub:
            return None
        return sub
