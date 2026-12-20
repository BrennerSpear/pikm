"""On-disk passkey vault: one atomic ``vault.json``, no decryption key at rest.

Each credential carries its own AES-256-GCM ciphertext of the password, sealed
in the browser with a key derived from that passkey's WebAuthn PRF output. The
key reaches this process only inside an unlock request and is never stored.
"""

import base64
import binascii
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_DATA_DIR = "/var/lib/pikm"
VERSION = 2
KEY_BYTES = 32
IV_BYTES = 12
TAG_BYTES = 16
MAX_PASSWORD_BYTES = 1024
MAX_CREDENTIAL_ID_BYTES = 1023  # WebAuthn's upper bound


class VaultError(RuntimeError):
    """The vault is unusable, or an operation on it was rejected."""


class BootstrapTokenError(VaultError):
    """The bootstrap token is wrong or already used."""


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise VaultError("invalid base64url value") from None


def write_private(path: Path, text: str, mode: int = 0o600) -> None:
    """Create or truncate ``path`` with exactly ``mode``, whatever the umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        os.fchmod(fd, mode)
        handle.write(text)


@dataclass(frozen=True)
class StoredCredential:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    ciphertext: bytes
    iv: bytes

    _BINARY = ("credential_id", "public_key", "ciphertext", "iv")

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "StoredCredential":
        sign_count = raw["sign_count"]
        if type(sign_count) is not int or sign_count < 0:
            raise ValueError("sign_count")
        return cls(sign_count=sign_count, **{name: b64u_decode(raw[name]) for name in cls._BINARY})

    def to_json(self) -> dict[str, Any]:
        encoded = {name: b64u_encode(getattr(self, name)) for name in self._BINARY}
        return {**encoded, "sign_count": self.sign_count}


@dataclass
class _State:
    bootstrap_token_hash: str | None
    credentials: list[StoredCredential]


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class Vault:
    """Reads ``vault.json`` on every call, so the CLI and web service stay in step."""

    def __init__(self, data_dir: str | os.PathLike[str] | None = None):
        self.dir = Path(data_dir or os.getenv("PIKM_DATA_DIR") or DEFAULT_DATA_DIR)
        self.path = self.dir / "vault.json"
        self.token_path = self.dir / "bootstrap.token"
        self._lock = threading.Lock()

    @contextmanager
    def _mutation_lock(self) -> Iterator[None]:
        """Serialize vault writes across both threads and processes (CLI + web)."""
        with self._lock:
            self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.dir, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    # ------------------------------------------------------------ persistence

    def _load(self) -> _State:
        try:
            raw = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return _State(None, [])
        except (OSError, ValueError):
            raise VaultError("vault.json is unreadable") from None
        try:
            if raw["version"] != VERSION:
                raise ValueError("version")
            token_hash = raw["bootstrap_token_hash"]
            if token_hash is not None and not isinstance(token_hash, str):
                raise ValueError("bootstrap_token_hash")
            return _State(token_hash, [StoredCredential.from_json(c) for c in raw["credentials"]])
        except (KeyError, TypeError, ValueError):
            raise VaultError("vault.json is corrupt") from None

    def _save(self, state: _State) -> None:
        document = {
            "version": VERSION,
            "bootstrap_token_hash": state.bootstrap_token_hash,
            "credentials": [c.to_json() for c in state.credentials],
        }
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=self.dir, prefix=".vault-")  # created 0600
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                json.dump(document, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, self.path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
        dir_fd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    # ------------------------------------------------------------------ state

    @property
    def credentials(self) -> list[StoredCredential]:
        return self._load().credentials

    @property
    def passkey_count(self) -> int:
        return len(self.credentials)

    @property
    def configured(self) -> bool:
        return self.passkey_count > 0

    @property
    def has_bootstrap_token(self) -> bool:
        return self._load().bootstrap_token_hash is not None

    def get(self, credential_id: bytes) -> StoredCredential:
        for credential in self.credentials:
            if credential.credential_id == credential_id:
                return credential
        raise VaultError("unknown credential")

    # -------------------------------------------------------- bootstrap token

    def issue_bootstrap_token(self) -> str:
        token = secrets.token_urlsafe(32)
        with self._mutation_lock():
            state = self._load()
            state.bootstrap_token_hash = _token_hash(token)
            self._save(state)
        return token

    @staticmethod
    def _token_matches(state: _State, token: str) -> bool:
        expected = state.bootstrap_token_hash
        return expected is not None and hmac.compare_digest(_token_hash(token), expected)

    def verify_bootstrap_token(self, token: str) -> bool:
        """Check without consuming; only ``enroll_credential`` spends the token."""
        return self._token_matches(self._load(), token)

    # ------------------------------------------------------------ credentials

    def enroll_credential(
        self,
        bootstrap_token: str,
        credential_id: bytes,
        public_key: bytes,
        sign_count: int,
        ciphertext: bytes,
        iv: bytes,
    ) -> StoredCredential:
        """Spend the bootstrap token and store the credential in one atomic write."""
        if not 0 < len(credential_id) <= MAX_CREDENTIAL_ID_BYTES or not public_key:
            raise VaultError("invalid credential")
        if len(iv) != IV_BYTES or not TAG_BYTES < len(ciphertext) <= MAX_PASSWORD_BYTES + TAG_BYTES:
            raise VaultError("invalid encrypted secret")
        credential = StoredCredential(credential_id, public_key, sign_count, ciphertext, iv)
        with self._mutation_lock():
            state = self._load()
            if not self._token_matches(state, bootstrap_token):
                raise BootstrapTokenError("invalid or already used bootstrap token")
            if any(c.credential_id == credential_id for c in state.credentials):
                raise VaultError("credential already enrolled")
            state.bootstrap_token_hash = None
            state.credentials.append(credential)
            self._save(state)
            self.token_path.unlink(missing_ok=True)
        return credential

    def decrypt(self, credential_id: bytes, key_bytes: bytes) -> str:
        """Open one credential's sealed password. Call only after verifying its assertion."""
        if len(key_bytes) != KEY_BYTES:
            raise VaultError("invalid vault key")
        credential = self.get(credential_id)
        key = bytearray(key_bytes)
        try:
            plaintext = AESGCM(key).decrypt(credential.iv, credential.ciphertext, credential_id)
        except InvalidTag:
            raise VaultError("vault key does not open this credential") from None
        finally:
            key[:] = bytes(KEY_BYTES)  # best effort: the caller's copy is beyond reach
        if not plaintext or any(not 0x20 <= byte <= 0x7E for byte in plaintext):
            raise VaultError("stored secret is not printable US ASCII")
        return plaintext.decode("ascii")

    def update_sign_count(self, credential_id: bytes, sign_count: int) -> None:
        """Advance the signature counter; a counter that fails to grow means a clone."""
        with self._mutation_lock():
            state = self._load()
            for index, credential in enumerate(state.credentials):
                if credential.credential_id == credential_id:
                    break
            else:
                raise VaultError("unknown credential")
            previous = credential.sign_count
            if previous > 0 and sign_count <= previous:
                raise VaultError("signature counter did not advance")
            if sign_count == previous:  # both zero: the authenticator keeps no counter
                return
            state.credentials[index] = replace(credential, sign_count=sign_count)
            self._save(state)

    def reset(self) -> None:
        with self._mutation_lock():
            self.path.unlink(missing_ok=True)
            self.token_path.unlink(missing_ok=True)
