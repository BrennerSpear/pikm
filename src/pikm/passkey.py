"""WebAuthn ceremonies with stateless, action-bound challenges.

A challenge is ``nonce(16) || expiry_u64(8) || hmac_sha256(key, ...)[:16]``,
where the MAC also covers the action and origin and the key lives only in this
process's memory. Issuing one stores nothing, so unauthenticated callers cannot
exhaust anything, and nothing here ever locks the real owner out. A nonce is
remembered only once a ceremony has verified cryptographically, which is what
stops a captured response from being replayed.
"""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)
from webauthn.registration.verify_registration_response import VerifiedRegistration

from .vault import StoredCredential, Vault, VaultError, b64u_decode

DEFAULT_ORIGIN = "http://localhost:8787"
CHALLENGE_TTL = 300  # seconds
ENROLL = "enroll"
_NONCE_BYTES, _MAC_BYTES = 16, 16
_BODY_BYTES = _NONCE_BYTES + 8
_DEFAULT_PORTS = {"https": 443, "http": 80}
# Everything py_webauthn raises on a bad response, including the plain decoding errors
# (base64, missing fields) that malformed input lets escape its own exception types.
_INVALID_RESPONSE = (WebAuthnException, ValueError, LookupError, TypeError, AttributeError)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_origin(origin: str | None) -> str:
    """Return ``scheme://host[:port]`` as a browser would send it, or raise ``ValueError``."""
    origin = (origin or os.getenv("PIKM_ORIGIN") or DEFAULT_ORIGIN).strip()
    parts = urlsplit(origin)
    host, port = parts.hostname, parts.port  # .port raises ValueError when malformed
    if (
        not host
        or "@" in parts.netloc
        or parts.path not in ("", "/")
        or "?" in origin
        or "#" in origin
    ):
        raise ValueError("origin must be scheme://host[:port] with no path, query or credentials")
    if parts.scheme != "https" and not (parts.scheme == "http" and _is_loopback(host)):
        raise ValueError("origin must be https (http is allowed for loopback only)")
    if ":" in host:
        host = f"[{host}]"
    if port in (None, _DEFAULT_PORTS[parts.scheme]):
        return f"{parts.scheme}://{host}"
    return f"{parts.scheme}://{host}:{port}"


def _rejected() -> HTTPException:
    return HTTPException(401, "passkey verification failed")


def _client_challenge(credential: dict[str, Any]) -> bytes:
    """The challenge the authenticator signed, read from the response's clientDataJSON."""
    try:
        client_data = json.loads(b64u_decode(credential["response"]["clientDataJSON"]))
        return b64u_decode(client_data["challenge"])
    except (KeyError, TypeError, ValueError, VaultError):
        raise _rejected() from None


class PasskeyAuth:
    def __init__(self, vault: Vault, origin: str | None = None):
        self.vault = vault
        self.origin = normalize_origin(origin)
        self.rp_id = urlsplit(self.origin).hostname
        self._key = secrets.token_bytes(32)  # per boot, RAM only
        self._spent_nonces: dict[bytes, int] = {}  # nonce -> expiry
        self._lock = threading.Lock()

    # -------------------------------------------------------------- challenges

    def _mac(self, body: bytes, action: str) -> bytes:
        message = b"\0".join((body, action.encode(), self.origin.encode()))
        return hmac.new(self._key, message, hashlib.sha256).digest()[:_MAC_BYTES]

    def issue_challenge(self, action: str) -> bytes:
        expiry = int(time.time()) + CHALLENGE_TTL
        body = secrets.token_bytes(_NONCE_BYTES) + struct.pack(">Q", expiry)
        return body + self._mac(body, action)

    def _open_challenge(self, challenge: bytes, action: str) -> tuple[bytes, int]:
        """Stateless check: ours, bound to ``action``, unexpired. Returns (nonce, expiry)."""
        body, mac = challenge[:_BODY_BYTES], challenge[_BODY_BYTES:]
        if len(challenge) != _BODY_BYTES + _MAC_BYTES or not hmac.compare_digest(
            mac, self._mac(body, action)
        ):
            raise _rejected()
        (expiry,) = struct.unpack(">Q", body[_NONCE_BYTES:])
        if expiry <= time.time():
            raise _rejected()
        return body[:_NONCE_BYTES], expiry

    def verify_and_spend_challenge(self, challenge: bytes, action: str) -> bytes:
        """Check the challenge and atomically mark its nonce used.

        Call only after the WebAuthn response has verified, so the spent set
        grows only with genuine ceremonies.
        """
        nonce, expiry = self._open_challenge(challenge, action)
        with self._lock:
            now = time.time()
            self._spent_nonces = {n: e for n, e in self._spent_nonces.items() if e > now}
            if nonce in self._spent_nonces:
                raise _rejected()
            self._spent_nonces[nonce] = expiry
        return nonce

    # ------------------------------------------------------------- ceremonies

    def _descriptors(self) -> list[PublicKeyCredentialDescriptor]:
        return [PublicKeyCredentialDescriptor(id=c.credential_id) for c in self.vault.credentials]

    def registration_options(self) -> dict[str, Any]:
        options = generate_registration_options(
            rp_id=self.rp_id,
            rp_name="PiKM",
            user_name="pikm",
            user_id=b"pikm",
            user_display_name="PiKM",
            challenge=self.issue_challenge(ENROLL),
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED
            ),
            exclude_credentials=self._descriptors(),
        )
        return json.loads(options_to_json(options))

    def verify_registration(self, credential: dict[str, Any]) -> VerifiedRegistration:
        challenge = _client_challenge(credential)
        self._open_challenge(challenge, ENROLL)  # cheap rejection before any parsing
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except _INVALID_RESPONSE:
            raise _rejected() from None
        self.verify_and_spend_challenge(challenge, ENROLL)
        return verified

    def authentication_options(self, action: str) -> dict[str, Any]:
        options = generate_authentication_options(
            rp_id=self.rp_id,
            challenge=self.issue_challenge(action),
            allow_credentials=self._descriptors(),
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return json.loads(options_to_json(options))

    def verify_authentication(self, credential: dict[str, Any], action: str) -> StoredCredential:
        challenge = _client_challenge(credential)
        self._open_challenge(challenge, action)  # cheap rejection before signature work
        try:
            credential_id = b64u_decode(credential["rawId"])
        except (KeyError, TypeError, VaultError):
            raise _rejected() from None
        stored = next((c for c in self.vault.credentials if c.credential_id == credential_id), None)
        if stored is None:
            raise _rejected()
        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except _INVALID_RESPONSE:
            raise _rejected() from None
        self.verify_and_spend_challenge(challenge, action)
        try:
            self.vault.update_sign_count(stored.credential_id, verified.new_sign_count)
        except VaultError:
            raise _rejected() from None
        return stored
