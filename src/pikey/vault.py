"""On-disk state for pikey: passkey credentials, the sealed secret, bootstrap token.

Everything lives in ``PIKEY_DATA_DIR`` (default ``/var/lib/pikey``):

``vault.json``
    Passkey credentials and, per credential, the sealed secret. Written
    atomically (temp file + ``os.replace``) with mode ``0600``.
``vault.key``
    Only present in ``local`` mode: a random 32-byte AES-256-GCM key, mode ``0600``.
``bootstrap.token``
    A single-use enrolment token (plain text, mode ``0600``). It is deleted the
    moment a passkey is registered with it.

Each credential carries its own sealed copy of the secret, in one of two modes:

``prf``
    Zero-knowledge. The browser encrypts the secret with AES-256-GCM, using the
    raw 32-byte WebAuthn PRF output as the key, and sends only
    ``{ciphertext, iv, salt}``. The key never touches this machine's disk; it is
    re-derived by the authenticator on every unlock.
``local``
    Fallback for browsers without the PRF extension. The secret is encrypted
    with the key in ``vault.key``. Callers must only decrypt after verifying a
    passkey assertion.

Nothing in this module logs secrets, keys or bootstrap tokens.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_DATA_DIR = "/var/lib/pikey"
VAULT_FILE = "vault.json"
KEY_FILE = "vault.key"
BOOTSTRAP_FILE = "bootstrap.token"

MODE_PRF = "prf"
MODE_LOCAL = "local"

KEY_BYTES = 32
IV_BYTES = 12
GCM_TAG_BYTES = 16
PRF_SALT_BYTES = 32
MAX_SECRET_BYTES = 1024
MIN_BOOTSTRAP_TOKEN_CHARS = 16
_VAULT_VERSION = 1


class VaultError(Exception):
    """Raised for invalid vault input or unusable vault state."""


def b64u_encode(data: bytes) -> str:
    """Base64url without padding, the encoding WebAuthn JSON uses."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode base64url or standard base64, with or without padding."""
    if not isinstance(text, str):
        raise VaultError("expected a base64 string")
    cleaned = text.strip().replace("+", "-").replace("/", "_").rstrip("=")
    try:
        return base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultError("invalid base64 value") from exc


@dataclass(frozen=True)
class StoredCredential:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    label: str
    created_at: int
    mode: str


def _write_private(path: Path, data: bytes, *, exclusive: bool = False) -> None:
    """Write ``data`` to ``path`` with mode 0600, atomically unless ``exclusive``."""
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


class Vault:
    """Thread-safe store for credentials, sealed secrets and the bootstrap token."""

    def __init__(self, data_dir: str | os.PathLike[str] | None = None) -> None:
        self.data_dir = Path(data_dir or os.environ.get("PIKEY_DATA_DIR") or DEFAULT_DATA_DIR)
        self._lock = threading.RLock()
        try:
            self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise VaultError(f"cannot create data directory {self.data_dir}") from exc
        self._state = self._load()

    # ------------------------------------------------------------------ files

    @property
    def _vault_path(self) -> Path:
        return self.data_dir / VAULT_FILE

    @property
    def _key_path(self) -> Path:
        return self.data_dir / KEY_FILE

    @property
    def _bootstrap_path(self) -> Path:
        return self.data_dir / BOOTSTRAP_FILE

    def _load(self) -> dict[str, Any]:
        try:
            raw = self._vault_path.read_bytes()
        except FileNotFoundError:
            return {"version": _VAULT_VERSION, "prf_salt": None, "credentials": []}
        except OSError as exc:
            raise VaultError("cannot read vault file") from exc
        try:
            state = json.loads(raw)
            if not isinstance(state, dict) or not isinstance(state.get("credentials"), list):
                raise ValueError("unexpected structure")
            for record in state["credentials"]:
                # Touch every field now so a damaged vault fails at startup.
                b64u_decode(record["credential_id"])
                b64u_decode(record["public_key"])
                int(record["sign_count"])
                if record["secret"]["mode"] not in (MODE_PRF, MODE_LOCAL):
                    raise ValueError("unknown secret mode")
        except (ValueError, KeyError, TypeError, VaultError) as exc:
            # Fail closed: never silently start over a damaged vault.
            raise VaultError("vault file is corrupt") from exc
        state.setdefault("version", _VAULT_VERSION)
        state.setdefault("prf_salt", None)
        return state

    def _save(self) -> None:
        payload = json.dumps(self._state, indent=2, sort_keys=True).encode("utf-8")
        try:
            _write_private(self._vault_path, payload)
        except OSError as exc:
            raise VaultError("cannot write vault file") from exc

    # ------------------------------------------------------------ credentials

    @staticmethod
    def _to_credential(record: dict[str, Any]) -> StoredCredential:
        return StoredCredential(
            credential_id=b64u_decode(record["credential_id"]),
            public_key=b64u_decode(record["public_key"]),
            sign_count=int(record["sign_count"]),
            label=str(record.get("label", "")),
            created_at=int(record.get("created_at", 0)),
            mode=record["secret"]["mode"],
        )

    def _find(self, credential_id: bytes) -> dict[str, Any] | None:
        wanted = b64u_encode(credential_id)
        for record in self._state["credentials"]:
            if record["credential_id"] == wanted:
                return record
        return None

    @property
    def passkey_count(self) -> int:
        with self._lock:
            return len(self._state["credentials"])

    @property
    def configured(self) -> bool:
        return self.passkey_count > 0

    @property
    def vault_mode(self) -> str | None:
        """``prf`` if any credential uses PRF, else ``local``; ``None`` if empty."""
        with self._lock:
            modes = {record["secret"]["mode"] for record in self._state["credentials"]}
        if not modes:
            return None
        return MODE_PRF if MODE_PRF in modes else MODE_LOCAL

    def list_credentials(self) -> list[StoredCredential]:
        with self._lock:
            return [self._to_credential(record) for record in self._state["credentials"]]

    def get_credential(self, credential_id: bytes) -> StoredCredential | None:
        with self._lock:
            record = self._find(credential_id)
            return self._to_credential(record) if record else None

    def add_credential(
        self,
        *,
        credential_id: bytes,
        public_key: bytes,
        sign_count: int,
        label: str,
        secret: dict[str, str],
    ) -> StoredCredential:
        """Persist a new passkey together with its sealed secret."""
        if secret.get("mode") not in (MODE_PRF, MODE_LOCAL):
            raise VaultError("unknown secret mode")
        record = {
            "credential_id": b64u_encode(credential_id),
            "public_key": b64u_encode(public_key),
            "sign_count": int(sign_count),
            "label": label,
            "created_at": int(time.time()),
            "secret": dict(secret),
        }
        with self._lock:
            if self._find(credential_id) is not None:
                raise VaultError("credential is already registered")
            self._state["credentials"].append(record)
            try:
                self._save()
            except VaultError:
                self._state["credentials"].remove(record)
                raise
            return self._to_credential(record)

    def update_sign_count(self, credential_id: bytes, sign_count: int) -> None:
        with self._lock:
            record = self._find(credential_id)
            if record is None:
                raise VaultError("unknown credential")
            previous = int(record["sign_count"])
            new_count = int(sign_count)
            # Reject concurrent/rolled-back assertions atomically under the vault lock.
            if previous > 0 and new_count <= previous:
                raise VaultError("passkey sign count did not advance")
            record["sign_count"] = new_count
            try:
                self._save()
            except VaultError:
                record["sign_count"] = previous
                raise

    # ---------------------------------------------------------------- secrets

    def prf_salt(self) -> bytes:
        """The vault-wide PRF salt, created on first use.

        One salt for every credential keeps ``/api/unlock/options`` simple: the
        PRF output still differs per credential because each authenticator
        mixes in its own per-credential secret.
        """
        with self._lock:
            if not self._state.get("prf_salt"):
                self._state["prf_salt"] = b64u_encode(secrets.token_bytes(PRF_SALT_BYTES))
                try:
                    self._save()
                except VaultError:
                    self._state["prf_salt"] = None
                    raise
            return b64u_decode(self._state["prf_salt"])

    def stored_prf_salt(self) -> bytes | None:
        """The PRF salt if one exists; never creates it."""
        with self._lock:
            salt = self._state.get("prf_salt")
            return b64u_decode(salt) if salt else None

    @staticmethod
    def prf_record(ciphertext: str, iv: str, salt: str) -> dict[str, str]:
        """Validate a browser-encrypted secret and return its storable record."""
        raw_ct, raw_iv, raw_salt = b64u_decode(ciphertext), b64u_decode(iv), b64u_decode(salt)
        if len(raw_iv) != IV_BYTES:
            raise VaultError("encrypted_secret.iv must be 12 bytes")
        if len(raw_salt) != PRF_SALT_BYTES:
            raise VaultError("encrypted_secret.salt must be 32 bytes")
        if not GCM_TAG_BYTES < len(raw_ct) <= MAX_SECRET_BYTES + GCM_TAG_BYTES:
            raise VaultError("encrypted_secret.ciphertext has an invalid length")
        return {
            "mode": MODE_PRF,
            "ciphertext": b64u_encode(raw_ct),
            "iv": b64u_encode(raw_iv),
            "salt": b64u_encode(raw_salt),
        }

    def _local_key(self, *, create: bool) -> bytes:
        try:
            key = self._key_path.read_bytes()
        except FileNotFoundError:
            if not create:
                raise VaultError("local vault key is missing") from None
            key = secrets.token_bytes(KEY_BYTES)
            try:
                _write_private(self._key_path, key, exclusive=True)
            except OSError as exc:
                raise VaultError("cannot write local vault key") from exc
            return key
        except OSError as exc:
            raise VaultError("cannot read local vault key") from exc
        if len(key) != KEY_BYTES:
            raise VaultError("local vault key is corrupt")
        return key

    def seal_local(self, plaintext: str, credential_id: bytes) -> dict[str, str]:
        """Encrypt ``plaintext`` with the on-disk key, bound to ``credential_id``."""
        data = plaintext.encode("utf-8")
        if not data:
            raise VaultError("secret must not be empty")
        if len(data) > MAX_SECRET_BYTES:
            raise VaultError("secret is too long")
        with self._lock:
            key = self._local_key(create=True)
        iv = secrets.token_bytes(IV_BYTES)
        ciphertext = AESGCM(key).encrypt(iv, data, credential_id)
        return {"mode": MODE_LOCAL, "ciphertext": b64u_encode(ciphertext), "iv": b64u_encode(iv)}

    def decrypt(self, credential_id: bytes, prf_output: bytes | None = None) -> str:
        """Return the secret sealed for ``credential_id``.

        The caller is responsible for having verified a passkey assertion for
        this exact credential first.
        """
        with self._lock:
            record = self._find(credential_id)
            if record is None:
                raise VaultError("unknown credential")
            secret = dict(record["secret"])
            if secret["mode"] == MODE_PRF:
                if prf_output is None:
                    raise VaultError("this passkey needs its PRF output to unlock")
                if len(prf_output) != KEY_BYTES:
                    raise VaultError("PRF output must be 32 bytes")
                key, aad = prf_output, None
            else:
                key, aad = self._local_key(create=False), credential_id
        try:
            data = AESGCM(key).decrypt(
                b64u_decode(secret["iv"]), b64u_decode(secret["ciphertext"]), aad
            )
            return data.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError, KeyError) as exc:
            raise VaultError("could not decrypt the stored secret") from exc

    # -------------------------------------------------------------- bootstrap

    def _read_bootstrap(self) -> str | None:
        try:
            token = self._bootstrap_path.read_text(encoding="utf-8").strip()
        except (FileNotFoundError, UnicodeDecodeError):
            return None
        except OSError as exc:
            raise VaultError("cannot read bootstrap token") from exc
        return token if len(token) >= MIN_BOOTSTRAP_TOKEN_CHARS else None

    @property
    def has_bootstrap_token(self) -> bool:
        with self._lock:
            return self._read_bootstrap() is not None

    def create_bootstrap_token(self) -> str:
        """Create (or replace) the single-use bootstrap token and return it."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            try:
                _write_private(self._bootstrap_path, (token + "\n").encode("ascii"))
            except OSError as exc:
                raise VaultError("cannot write bootstrap token") from exc
        return token

    def verify_bootstrap_token(self, candidate: str) -> bool:
        """Constant-time check of ``candidate`` against the pending token."""
        with self._lock:
            expected = self._read_bootstrap()
        supplied = (candidate or "").strip().encode("utf-8")
        if expected is None:
            # Still burn a comparison so "no token" and "wrong token" look alike.
            secrets.compare_digest(supplied, secrets.token_bytes(32))
            return False
        return secrets.compare_digest(supplied, expected.encode("utf-8"))

    def consume_bootstrap_token(self, candidate: str) -> bool:
        """Verify and delete the token in one step. True only for the winner."""
        with self._lock:
            if not self.verify_bootstrap_token(candidate):
                return False
            try:
                self._bootstrap_path.unlink()
            except FileNotFoundError:
                return False
            except OSError as exc:
                raise VaultError("cannot delete bootstrap token") from exc
            return True


def main(argv: list[str] | None = None) -> int:
    """``python -m pikey.vault new-token`` prints a fresh single-use bootstrap token."""
    parser = argparse.ArgumentParser(prog="python -m pikey.vault", description=main.__doc__)
    parser.add_argument("command", choices=["new-token", "status"])
    parser.add_argument(
        "--data-dir", default=None, help=f"default: $PIKEY_DATA_DIR or {DEFAULT_DATA_DIR}"
    )
    args = parser.parse_args(argv)
    try:
        vault = Vault(args.data_dir)
        if args.command == "new-token":
            # Printing here is the operator's explicit request, not logging.
            print(vault.create_bootstrap_token())
        else:
            print(
                json.dumps(
                    {
                        "data_dir": str(vault.data_dir),
                        "passkey_count": vault.passkey_count,
                        "vault_mode": vault.vault_mode,
                        "bootstrap_token_pending": vault.has_bootstrap_token,
                    }
                )
            )
    except VaultError as exc:
        print(f"pikey: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
