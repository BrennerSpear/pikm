"""WebAuthn passkey registration and assertion verification for pikey.

Built on ``py_webauthn``. This module owns the three things that make the
passkey gate trustworthy:

* strict relying-party ID and origin enforcement,
* single-use, short-lived challenges that are deleted on the first verify
  attempt (successful or not), each bound to one purpose so an assertion made
  for a harmless key press can never be replayed as an unlock,
* a global lockout after repeated failures.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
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
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from pikey.vault import StoredCredential, Vault, VaultError, b64u_decode

log = logging.getLogger("pikey.auth")

DEFAULT_ORIGIN = "http://localhost:8787"
RP_NAME = "pikey"
CHALLENGE_TTL_SECONDS = 120.0
MAX_PENDING_CHALLENGES = 64
MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 300.0

PURPOSE_REGISTER = "register"
PURPOSE_UNLOCK = "unlock"
PURPOSE_KEY = "key"

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class AuthError(HTTPException):
    """An authentication step failed. FastAPI renders it as ``{"detail": ...}``."""

    def __init__(
        self, detail: str, status_code: int = 401, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(status_code, detail, headers)


class RateLimited(AuthError):
    """Too many recent failures; the caller is locked out."""

    def __init__(self, retry_after: float) -> None:
        super().__init__(
            "too many failed attempts; try again later",
            status_code=429,
            headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
        )


def normalize_origin(origin: str | None) -> str:
    """Validate and canonicalise an origin such as ``https://pikey.example.ts.net``.

    WebAuthn only runs in secure contexts, so plain ``http`` is accepted for
    loopback hosts only.
    """
    value = (origin or os.environ.get("PIKEY_ORIGIN") or DEFAULT_ORIGIN).strip().rstrip("/")
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"PIKEY_ORIGIN must look like https://host[:port], got {value!r}")
    if parts.path or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError("PIKEY_ORIGIN must be a bare origin without path, query or credentials")
    if parts.scheme == "http" and host not in _LOOPBACK_HOSTS and not host.endswith(".localhost"):
        raise ValueError("PIKEY_ORIGIN must use https unless the host is localhost")
    port = parts.port
    default_port = 443 if parts.scheme == "https" else 80
    netloc = host if port is None or port == default_port else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}"


class RateLimiter:
    """Global sliding-window lockout.

    Deliberately not per-IP: pikey normally sits behind a local reverse proxy
    where every request arrives from loopback, and a per-client limit that is
    trivially reset is worse than none.
    """

    def __init__(self) -> None:
        self.clock = time.monotonic
        self._failures: deque[float] = deque()
        self._lock = threading.Lock()

    def retry_after(self) -> float:
        """Seconds until the lockout lifts, or 0 when not locked out."""
        with self._lock:
            now = self.clock()
            while self._failures and self._failures[0] <= now - FAILURE_WINDOW_SECONDS:
                self._failures.popleft()
            if len(self._failures) < MAX_FAILURES:
                return 0.0
            # Free again once fewer than MAX_FAILURES remain inside the window.
            return self._failures[-MAX_FAILURES] + FAILURE_WINDOW_SECONDS - now

    @property
    def locked_out(self) -> bool:
        return self.retry_after() > 0

    def check(self) -> None:
        """Raise :class:`RateLimited` while locked out."""
        wait = self.retry_after()
        if wait > 0:
            raise RateLimited(wait)

    def record_failure(self) -> None:
        with self._lock:
            self._failures.append(self.clock())

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


@dataclass
class PendingChallenge:
    purpose: str
    expires_at: float
    data: dict[str, Any] = field(default_factory=dict)


class ChallengeStore:
    """In-memory, single-use challenges with a short TTL."""

    def __init__(self) -> None:
        self.clock = time.monotonic
        self._pending: OrderedDict[bytes, PendingChallenge] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, challenge: bytes, purpose: str, data: dict[str, Any] | None = None) -> None:
        with self._lock:
            now = self.clock()
            for key in [k for k, v in self._pending.items() if v.expires_at <= now]:
                del self._pending[key]
            while len(self._pending) >= MAX_PENDING_CHALLENGES:
                self._pending.popitem(last=False)  # evict the oldest
            self._pending[challenge] = PendingChallenge(
                purpose, now + CHALLENGE_TTL_SECONDS, data or {}
            )

    def consume(self, challenge: bytes, purpose: str) -> PendingChallenge:
        """Remove and return the challenge. It is gone even if this call fails."""
        with self._lock:
            pending = self._pending.pop(challenge, None)
        if pending is None:
            raise AuthError("challenge is unknown or was already used")
        if pending.expires_at <= self.clock():
            raise AuthError("challenge has expired")
        if pending.purpose != purpose:
            raise AuthError("challenge was issued for a different action")
        return pending


def _challenge_from_credential(credential: dict[str, Any]) -> bytes:
    """Pull the challenge out of ``clientDataJSON`` so we can look it up.

    This value is untrusted here; ``py_webauthn`` re-checks it against the
    challenge we issued, together with type, origin and signature.
    """
    try:
        client_data = json.loads(b64u_decode(credential["response"]["clientDataJSON"]))
        challenge = b64u_decode(client_data["challenge"])
    except (KeyError, TypeError, ValueError, VaultError) as exc:
        raise AuthError("malformed credential") from exc
    if not challenge:
        raise AuthError("malformed credential")
    return challenge


class PasskeyAuth:
    """Passkey registration and assertion verification against a :class:`Vault`."""

    def __init__(self, vault: Vault, origin: str | None = None) -> None:
        self.vault = vault
        self.origin = normalize_origin(origin)
        # The relying-party ID is always the origin's host, so the two cannot disagree.
        self.rp_id = urlsplit(self.origin).hostname
        self.challenges = ChallengeStore()
        self.limiter = RateLimiter()

    # ----------------------------------------------------------------- shared

    @staticmethod
    def _descriptors(credentials: list[StoredCredential]) -> list[PublicKeyCredentialDescriptor]:
        return [PublicKeyCredentialDescriptor(id=c.credential_id) for c in credentials]

    def _fail(self, message: str, exc: Exception | None = None) -> AuthError:
        """Record a failure towards the lockout and build the error to raise."""
        self.limiter.record_failure()
        # Exception class only: library messages can echo request material.
        log.warning("auth failure: %s%s", message, f" ({type(exc).__name__})" if exc else "")
        return AuthError(message)

    def _consume(self, credential: dict[str, Any], purpose: str) -> tuple[bytes, PendingChallenge]:
        self.limiter.check()
        if not isinstance(credential, dict):
            raise self._fail("malformed credential")
        try:
            challenge = _challenge_from_credential(credential)
            return challenge, self.challenges.consume(challenge, purpose)
        except AuthError as exc:
            raise self._fail(exc.detail) from None

    # ----------------------------------------------------------- registration

    def registration_options(self, label: str) -> dict[str, Any]:
        self.limiter.check()
        options = generate_registration_options(
            rp_id=self.rp_id,
            rp_name=RP_NAME,
            user_name=label,
            user_display_name=label,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=self._descriptors(self.vault.list_credentials()),
            timeout=int(CHALLENGE_TTL_SECONDS * 1000),
        )
        self.challenges.add(options.challenge, PURPOSE_REGISTER, {"label": label})
        return json.loads(options_to_json(options))

    def verify_registration(self, credential: dict[str, Any]) -> tuple[Any, PendingChallenge]:
        """Verify an attestation. Returns ``(VerifiedRegistration, pending)``.

        The caller stores the credential; nothing is persisted here.
        """
        challenge, pending = self._consume(credential, PURPOSE_REGISTER)
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except Exception as exc:  # py_webauthn raises several unrelated types
            raise self._fail("passkey registration could not be verified", exc) from None
        if self.vault.get_credential(verified.credential_id) is not None:
            raise self._fail("this passkey is already registered")
        return verified, pending

    # --------------------------------------------------------- authentication

    def authentication_options(self, purpose: str) -> dict[str, Any]:
        self.limiter.check()
        credentials = self.vault.list_credentials()
        if not credentials:
            raise AuthError("no passkey is registered yet", 409)
        options = generate_authentication_options(
            rp_id=self.rp_id,
            allow_credentials=self._descriptors(credentials),
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=int(CHALLENGE_TTL_SECONDS * 1000),
        )
        self.challenges.add(options.challenge, purpose)
        return json.loads(options_to_json(options))

    def verify_authentication(self, credential: dict[str, Any], purpose: str) -> StoredCredential:
        """Verify an assertion for ``purpose`` and return the credential that signed it."""
        challenge, _ = self._consume(credential, purpose)
        try:
            credential_id = b64u_decode(credential.get("rawId") or credential["id"])
        except (KeyError, TypeError, VaultError) as exc:
            raise self._fail("malformed credential", exc) from None
        stored = self.vault.get_credential(credential_id)
        if stored is None:
            raise self._fail("unknown passkey")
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
        except Exception as exc:
            raise self._fail("passkey assertion could not be verified", exc) from None
        if verified.credential_id != stored.credential_id:
            raise self._fail("passkey assertion could not be verified")
        # py_webauthn compared the counter with our snapshot in ``stored``; the
        # vault repeats that check atomically with the write, so two racing
        # assertions that carry the same counter (a cloned key) cannot both pass.
        try:
            self.vault.update_sign_count(stored.credential_id, verified.new_sign_count)
        except VaultError as exc:
            raise self._fail("passkey signature counter could not be advanced", exc) from None
        self.limiter.reset()
        return stored
