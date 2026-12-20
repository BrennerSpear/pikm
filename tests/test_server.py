"""End-to-end tests for the pikey API.

WebAuthn is exercised for real: ``SoftAuthenticator`` is an in-memory P-256
authenticator that produces genuine attestations and signed assertions, so
``py_webauthn`` verifies actual signatures, origins and challenges. Only the
USB HID device is faked.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import struct
import sys
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pikey import server
from pikey.hid import SPECIAL_KEYS, HIDDevice, HIDError
from pikey.server import create_app
from pikey.vault import Vault, VaultError, b64u_decode, b64u_encode

ORIGIN = "https://pikey.example.ts.net"
RP_ID = "pikey.example.ts.net"
PASSWORD = "correct-Horse-battery-staple-42!"


class FakeHID:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.ready = True
        self.fail = False

    def is_ready(self) -> bool:
        return self.ready

    def wake(self) -> None:
        self.calls.append(("wake",))

    def type_text(self, text: str, press_enter: bool = True) -> None:
        if self.fail:
            raise HIDError(f"device vanished while typing {text}")
        self.calls.append(("type", text, press_enter))

    def send_special_key(self, name: str) -> None:
        self.calls.append(("key", name))


class SoftAuthenticator:
    """A minimal software passkey: ES256, 'none' attestation, user verified."""

    def __init__(self, rp_id: str = RP_ID, origin: str = ORIGIN, counter: int = 0) -> None:
        self.rp_id = rp_id
        self.origin = origin
        self.counter = counter
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.prf_key = os.urandom(32)  # what the PRF extension would return

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def _auth_data(self, flags: int, extra: bytes = b"") -> bytes:
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        return rp_hash + bytes([flags]) + struct.pack(">I", self.counter) + extra

    def _envelope(self, response: dict) -> dict:
        cid = b64u_encode(self.credential_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": {},
        }

    def create(self, options: dict) -> dict:
        numbers = self.private_key.public_key().public_numbers()
        cose_key = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )
        attested = bytes(16) + struct.pack(">H", len(self.credential_id)) + self.credential_id
        auth_data = self._auth_data(0x01 | 0x04 | 0x40, attested + cose_key)  # UP | UV | AT
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return self._envelope(
            {
                "clientDataJSON": b64u_encode(
                    self._client_data("webauthn.create", options["challenge"])
                ),
                "attestationObject": b64u_encode(attestation),
            }
        )

    def get(self, options: dict, bump: bool = True) -> dict:
        if bump:
            self.counter += 1
        client_data = self._client_data("webauthn.get", options["challenge"])
        auth_data = self._auth_data(0x01 | 0x04)  # UP | UV
        signature = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return self._envelope(
            {
                "clientDataJSON": b64u_encode(client_data),
                "authenticatorData": b64u_encode(auth_data),
                "signature": b64u_encode(signature),
            }
        )

    def seal(self, plaintext: str) -> dict:
        """What the browser does in PRF mode: AES-256-GCM keyed by raw PRF output."""
        iv = os.urandom(12)
        ciphertext = AESGCM(self.prf_key).encrypt(iv, plaintext.encode(), None)
        return {"ciphertext": b64u_encode(ciphertext), "iv": b64u_encode(iv)}


class Env:
    """One app instance plus helpers; records every response body for leak checks."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.hid = FakeHID()
        self.app = create_app(data_dir=data_dir, hid=self.hid, origin=ORIGIN)
        self.client = TestClient(self.app, headers={"Origin": ORIGIN})
        self.vault: Vault = self.app.state.vault
        self.bodies: list[str] = []

    def post(self, path: str, body: dict | None = None, **kwargs):
        response = self.client.post(path, json=body or {}, **kwargs)
        self.bodies.append(response.text)
        return response

    def status(self) -> dict:
        response = self.client.get("/api/status")
        self.bodies.append(response.text)
        assert response.status_code == 200
        return response.json()

    def register(
        self, authenticator: SoftAuthenticator, mode: str = "local", token: str | None = None
    ):
        token = token or self.vault.create_bootstrap_token()
        response = self.post("/api/register/options", {"bootstrap_token": token, "label": "Phone"})
        assert response.status_code == 200, response.text
        data = response.json()
        body = {"bootstrap_token": token, "credential": authenticator.create(data["options"])}
        if mode == "prf":
            body["encrypted_secret"] = authenticator.seal(PASSWORD)
        else:
            body["plaintext_secret"] = PASSWORD
        return self.post("/api/register/verify", body)

    def assertion(self, authenticator: SoftAuthenticator, kind: str = "unlock", **kwargs) -> dict:
        response = self.post(f"/api/{kind}/options")
        assert response.status_code == 200, response.text
        return authenticator.get(response.json()["options"], **kwargs)

    def unlock(self, authenticator: SoftAuthenticator, **extra):
        body = {"credential": self.assertion(authenticator), **extra}
        return self.post("/api/unlock/verify", body)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path / "data")


def disk_bytes(data_dir: Path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(data_dir.iterdir()) if p.is_file())


# --------------------------------------------------------------------- status


def test_status_unconfigured(env: Env):
    assert env.status() == {
        "configured": False,
        "passkey_count": 0,
        "vault_mode": None,
        "hid_ready": True,
        "has_bootstrap_token": False,
        "rp_id": RP_ID,
        "origin": ORIGIN,
        "locked_out": False,
    }


def test_status_configured_and_hid_offline(env: Env):
    assert env.register(SoftAuthenticator()).json() == {"ok": True, "vault_mode": "local"}
    env.hid.ready = False
    status = env.status()
    assert status["configured"] is True
    assert status["passkey_count"] == 1
    assert status["vault_mode"] == "local"
    assert status["hid_ready"] is False


def test_index_and_security_headers(env: Env):
    page = env.client.get("/")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    api = env.client.get("/api/status")
    assert api.headers["cache-control"] == "no-store"
    assert api.headers["x-content-type-options"] == "nosniff"
    assert api.headers["x-frame-options"] == "DENY"
    assert env.post("/api/unlock/options").headers["cache-control"] == "no-store"


def test_rp_id_derived_from_origin(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PIKEY_ORIGIN", "http://localhost:8787/")
    app = create_app(data_dir=tmp_path, hid=FakeHID())
    status = TestClient(app).get("/api/status").json()
    assert (status["rp_id"], status["origin"]) == ("localhost", "http://localhost:8787")


@pytest.mark.parametrize(
    "origin",
    [
        "http://pikey.example.ts.net",  # http only allowed on loopback
        "https://pikey.example.ts.net/app",  # not a bare origin
        "pikey.example.ts.net",  # no scheme
    ],
)
def test_bad_origin_config_rejected(tmp_path: Path, origin):
    with pytest.raises(ValueError):
        create_app(data_dir=tmp_path, hid=FakeHID(), origin=origin)


# ------------------------------------------------------------------ bootstrap


def test_bootstrap_token_required(env: Env):
    env.vault.create_bootstrap_token()
    assert (
        env.post("/api/register/options", {"bootstrap_token": "wrong-token-000000000"}).status_code
        == 401
    )
    assert env.post("/api/register/options", {"bootstrap_token": ""}).status_code == 401
    assert env.post("/api/register/options", {}).status_code == 422
    assert env.status()["configured"] is False


def test_no_pending_token_rejects_everything(env: Env):
    assert (
        env.post("/api/register/options", {"bootstrap_token": "anything-at-all-123456"}).status_code
        == 401
    )
    (env.data_dir / "bootstrap.token").write_text("\n")  # an empty token must never match
    assert env.post("/api/register/options", {"bootstrap_token": ""}).status_code == 401


def test_register_verify_rechecks_token(env: Env):
    token = env.vault.create_bootstrap_token()
    authenticator = SoftAuthenticator()
    options = env.post("/api/register/options", {"bootstrap_token": token}).json()["options"]
    response = env.post(
        "/api/register/verify",
        {
            "bootstrap_token": "wrong-token-000000000",
            "credential": authenticator.create(options),
            "plaintext_secret": PASSWORD,
        },
    )
    assert response.status_code == 401
    assert env.status()["configured"] is False
    assert env.vault.has_bootstrap_token  # a failed attempt does not burn the token


def test_bootstrap_token_is_single_use(env: Env):
    token = env.vault.create_bootstrap_token()
    assert env.register(SoftAuthenticator(), token=token).status_code == 200
    assert not (env.data_dir / "bootstrap.token").exists()
    assert not env.vault.has_bootstrap_token

    assert env.post("/api/register/options", {"bootstrap_token": token}).status_code == 401
    assert env.status()["passkey_count"] == 1


def test_registration_requires_exactly_one_secret(env: Env):
    token = env.vault.create_bootstrap_token()
    authenticator = SoftAuthenticator()
    data = env.post("/api/register/options", {"bootstrap_token": token}).json()
    base = {"bootstrap_token": token, "credential": authenticator.create(data["options"])}
    assert env.post("/api/register/verify", base).status_code == 400
    both = {
        **base,
        "plaintext_secret": PASSWORD,
        "encrypted_secret": authenticator.seal(PASSWORD),
    }
    assert env.post("/api/register/verify", both).status_code == 400
    assert (
        env.post("/api/register/verify", {**base, "plaintext_secret": "pässword"}).status_code
        == 400
    )
    assert env.status()["configured"] is False


# ----------------------------------------------------------------- local mode


def test_local_mode_roundtrip(env: Env):
    authenticator = SoftAuthenticator()
    assert env.register(authenticator, mode="local").json() == {"ok": True, "vault_mode": "local"}

    key_file = env.data_dir / "vault.key"
    assert len(key_file.read_bytes()) == 32
    for name in ("vault.key", "vault.json"):
        assert stat.S_IMODE((env.data_dir / name).stat().st_mode) == 0o600
    assert stat.S_IMODE(env.data_dir.stat().st_mode) == 0o700
    assert PASSWORD.encode() not in disk_bytes(env.data_dir)
    assert not list(env.data_dir.glob("*.tmp"))

    options = env.post("/api/unlock/options").json()
    assert options["vault_mode"] == "local"
    assert options["prf_salt"] is None
    assert options["options"]["rpId"] == RP_ID
    assert options["options"]["userVerification"] == "required"
    assert options["options"]["allowCredentials"][0]["id"] == b64u_encode(
        authenticator.credential_id
    )

    response = env.post("/api/unlock/verify", {"credential": authenticator.get(options["options"])})
    assert response.json() == {"ok": True}
    assert env.hid.calls == [("wake",), ("type", PASSWORD, True)]


def test_unlock_always_wakes_and_presses_enter(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    # The old opt-out flags are gone; sending them changes nothing.
    assert env.unlock(authenticator, wake=False, press_enter=False).status_code == 200
    assert env.hid.calls == [("wake",), ("type", PASSWORD, True)]

    # A fresh process over the same data dir still unlocks, with the stored counter.
    restarted = Env(env.data_dir)
    assert restarted.status()["passkey_count"] == 1
    assert restarted.vault.list_credentials()[0].sign_count == 1
    assert restarted.unlock(authenticator).status_code == 200
    assert restarted.hid.calls == [("wake",), ("type", PASSWORD, True)]


def test_local_mode_never_decrypts_without_valid_assertion(env: Env):
    env.register(SoftAuthenticator())
    stranger = SoftAuthenticator()  # valid signature, but not a registered passkey
    assert env.unlock(stranger).status_code == 401

    imposter = SoftAuthenticator()  # claims the registered id, signs with its own key
    imposter.credential_id = env.vault.list_credentials()[0].credential_id
    assert env.unlock(imposter).status_code == 401
    assert env.hid.calls == []


def test_unlock_before_registration(env: Env):
    assert env.post("/api/unlock/options").status_code == 409
    assert env.post("/api/key/options").status_code == 409


# ------------------------------------------------------------------- prf mode


def test_prf_mode_roundtrip_is_zero_knowledge(env: Env):
    authenticator = SoftAuthenticator()
    assert env.register(authenticator, mode="prf").json() == {"ok": True, "vault_mode": "prf"}
    assert env.status()["vault_mode"] == "prf"

    on_disk = disk_bytes(env.data_dir)
    assert not (env.data_dir / "vault.key").exists()
    assert PASSWORD.encode() not in on_disk
    assert authenticator.prf_key not in on_disk
    assert b64u_encode(authenticator.prf_key).encode() not in on_disk

    options = env.post("/api/unlock/options").json()
    assert options["vault_mode"] == "prf"
    assert len(b64u_decode(options["prf_salt"])) == 32
    response = env.post(
        "/api/unlock/verify",
        {
            "credential": authenticator.get(options["options"]),
            "prf_output_b64": b64u_encode(authenticator.prf_key),
        },
    )
    assert response.json() == {"ok": True}
    assert env.hid.calls == [("wake",), ("type", PASSWORD, True)]


def test_prf_salt_is_stable_and_issued_at_registration(env: Env):
    token = env.vault.create_bootstrap_token()
    issued = env.post("/api/register/options", {"bootstrap_token": token}).json()["prf_salt"]
    assert len(b64u_decode(issued)) == 32
    env.register(SoftAuthenticator(), mode="prf", token=token)
    assert env.post("/api/unlock/options").json()["prf_salt"] == issued


def test_prf_mode_wrong_or_missing_prf_output(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator, mode="prf")
    assert env.unlock(authenticator).status_code == 400
    assert env.unlock(authenticator, prf_output_b64=b64u_encode(os.urandom(32))).status_code == 400
    assert env.unlock(authenticator, prf_output_b64=b64u_encode(b"short")).status_code == 400
    assert env.unlock(authenticator, prf_output_b64="!!not base64!!").status_code == 400
    assert env.hid.calls == []
    # Standard (non-url) base64 with padding is accepted too.
    import base64

    standard = base64.b64encode(authenticator.prf_key).decode()
    assert env.unlock(authenticator, prf_output_b64=standard).status_code == 200


def test_prf_registration_validates_ciphertext_shape(env: Env):
    token = env.vault.create_bootstrap_token()
    authenticator = SoftAuthenticator()
    data = env.post("/api/register/options", {"bootstrap_token": token}).json()
    sealed = authenticator.seal(PASSWORD)
    sealed["iv"] = b64u_encode(os.urandom(16))
    response = env.post(
        "/api/register/verify",
        {
            "bootstrap_token": token,
            "credential": authenticator.create(data["options"]),
            "encrypted_secret": sealed,
        },
    )
    assert response.status_code == 400
    assert env.status()["configured"] is False
    assert env.vault.has_bootstrap_token


def test_second_passkey_gets_its_own_sealed_secret(env: Env):
    first, second = SoftAuthenticator(), SoftAuthenticator()
    env.register(first, mode="prf")
    env.register(second, mode="local")
    assert env.status()["passkey_count"] == 2
    assert env.unlock(first, prf_output_b64=b64u_encode(first.prf_key)).status_code == 200
    assert env.unlock(second).status_code == 200
    # One passkey's PRF output cannot open another's secret.
    third = SoftAuthenticator()
    env.register(third, mode="prf")
    assert env.unlock(third, prf_output_b64=b64u_encode(first.prf_key)).status_code == 400


# ------------------------------------------------------- replay / challenges


def test_challenge_replay_rejected(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    credential = env.assertion(authenticator)
    assert env.post("/api/unlock/verify", {"credential": credential}).status_code == 200
    replay = env.post("/api/unlock/verify", {"credential": credential})
    assert replay.status_code == 401
    assert len(env.hid.calls) == 2  # only the first unlock typed anything


def test_challenge_is_burned_by_a_failed_attempt(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    options = env.post("/api/unlock/options").json()["options"]
    good = authenticator.get(options)
    tampered = json.loads(json.dumps(good))
    tampered["response"]["signature"] = b64u_encode(os.urandom(70))
    assert env.post("/api/unlock/verify", {"credential": tampered}).status_code == 401
    assert env.post("/api/unlock/verify", {"credential": good}).status_code == 401
    assert env.hid.calls == []


def test_registration_challenge_replay_rejected(env: Env):
    token = env.vault.create_bootstrap_token()
    authenticator = SoftAuthenticator()
    options = env.post("/api/register/options", {"bootstrap_token": token}).json()["options"]
    body = {
        "bootstrap_token": token,
        "credential": authenticator.create(options),
        "plaintext_secret": PASSWORD,
    }
    assert env.post("/api/register/verify", body).status_code == 200
    body["bootstrap_token"] = env.vault.create_bootstrap_token()
    assert env.post("/api/register/verify", body).status_code == 401
    assert env.status()["passkey_count"] == 1


def test_challenge_expires(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    now = [1000.0]
    env.app.state.auth.challenges.clock = lambda: now[0]
    credential = env.assertion(authenticator)
    now[0] += 121
    assert env.post("/api/unlock/verify", {"credential": credential}).status_code == 401
    assert env.hid.calls == []


def test_challenge_is_bound_to_its_purpose(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    # An assertion made for a harmless key press must not unlock.
    credential = env.assertion(authenticator, kind="key")
    assert env.post("/api/unlock/verify", {"credential": credential}).status_code == 401
    credential = env.assertion(authenticator, kind="unlock")
    assert (
        env.post("/api/key/verify", {"credential": credential, "key": "enter"}).status_code == 401
    )
    assert env.hid.calls == []


def test_sign_count_rollback_rejected(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    assert env.unlock(authenticator).status_code == 200  # counter 1
    assert env.unlock(authenticator).status_code == 200  # counter 2
    credential = env.assertion(authenticator, bump=False)  # counter still 2: a clone
    assert env.post("/api/unlock/verify", {"credential": credential}).status_code == 401
    authenticator.counter = 1
    assert env.unlock(authenticator).status_code == 401  # bumps to 2 again
    assert env.vault.list_credentials()[0].sign_count == 2
    assert len(env.hid.calls) == 4


def test_vault_refuses_a_sign_count_that_does_not_advance(env: Env):
    # The vault's own check is what stops two racing assertions with one counter.
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    credential_id = authenticator.credential_id
    env.vault.update_sign_count(credential_id, 0)  # counterless: fine
    env.vault.update_sign_count(credential_id, 5)
    for stale in (5, 4, 0):
        with pytest.raises(VaultError):
            env.vault.update_sign_count(credential_id, stale)
    assert Vault(env.data_dir).list_credentials()[0].sign_count == 5


def test_sign_count_update_failure_is_401_and_counts_towards_lockout(env: Env, monkeypatch):
    authenticator = SoftAuthenticator()
    env.register(authenticator)

    def lost_the_race(credential_id, sign_count):
        raise VaultError("passkey sign count did not advance")

    monkeypatch.setattr(env.vault, "update_sign_count", lost_the_race)
    for _ in range(5):
        response = env.unlock(authenticator)
        assert response.status_code == 401
        assert set(response.json()) == {"detail"}
    assert env.hid.calls == []
    assert env.status()["locked_out"] is True


def test_failed_vault_write_keeps_the_old_state(env: Env, monkeypatch):
    authenticator = SoftAuthenticator()
    env.register(authenticator)

    def disk_full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("pikey.vault._write_private", disk_full)
    assert env.unlock(authenticator).status_code == 401
    with pytest.raises(VaultError):
        env.vault.add_credential(
            credential_id=b"x" * 32,
            public_key=b"k",
            sign_count=0,
            label="x",
            secret={"mode": "prf"},
        )
    assert env.status()["passkey_count"] == 1
    assert env.vault.list_credentials()[0].sign_count == 0
    assert env.hid.calls == []


def test_counterless_passkeys_are_allowed(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    for _ in range(2):
        credential = env.assertion(authenticator, bump=False)  # always 0, like synced passkeys
        assert env.post("/api/unlock/verify", {"credential": credential}).status_code == 200


# ---------------------------------------------------------------------- origin


def test_origin_header_enforced_on_mutating_api(env: Env):
    for headers in (
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Origin": ORIGIN + ".evil.example"},
    ):
        response = env.client.post("/api/unlock/options", json={}, headers=headers)
        assert response.status_code == 403
        assert response.json() == {"detail": "invalid origin"}
        assert response.headers["cache-control"] == "no-store"
    bare = TestClient(env.app)  # no Origin header at all
    assert bare.post("/api/unlock/options", json={}).status_code == 403
    assert bare.post("/api/key/verify", json={"credential": {}, "key": "enter"}).status_code == 403
    assert bare.get("/api/status").status_code == 200  # reads are not origin-gated


def test_webauthn_origin_mismatch_rejected(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    # A phishing page: right key, right challenge, wrong origin in clientDataJSON.
    authenticator.origin = "https://pikey.example.ts.net.evil.example"
    assert env.unlock(authenticator).status_code == 401
    authenticator.origin = ORIGIN
    authenticator.rp_id = "evil.example"
    assert env.unlock(authenticator).status_code == 401
    assert env.hid.calls == []


def test_registration_origin_mismatch_rejected(env: Env):
    response = env.register(SoftAuthenticator(origin="https://evil.example"))
    assert response.status_code == 401
    assert env.status()["configured"] is False
    assert env.vault.has_bootstrap_token


# ------------------------------------------------------------------ rate limit


def test_lockout_after_five_failures(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    limiter = env.app.state.auth.limiter
    now = [5000.0]
    limiter.clock = lambda: now[0]

    stranger = SoftAuthenticator()
    for _ in range(5):
        assert env.status()["locked_out"] is False
        assert env.unlock(stranger).status_code == 401
    assert env.status()["locked_out"] is True

    for path in ("/api/unlock/options", "/api/key/options"):
        blocked = env.post(path)
        assert blocked.status_code == 429
        assert 0 < int(blocked.headers["retry-after"]) <= 300
        assert blocked.json() == {"detail": "too many failed attempts; try again later"}
    # Even a genuine assertion for a still-pending challenge is refused while locked out.
    assert env.post("/api/unlock/verify", {"credential": {"response": {}}}).status_code == 429
    assert env.post("/api/register/options", {"bootstrap_token": "x" * 20}).status_code == 429
    assert env.hid.calls == []

    now[0] += 301
    assert env.status()["locked_out"] is False
    assert env.unlock(authenticator).status_code == 200


def test_bad_bootstrap_tokens_count_towards_lockout(env: Env):
    token = env.vault.create_bootstrap_token()
    for _ in range(5):
        assert (
            env.post(
                "/api/register/options", {"bootstrap_token": "guess-000000000000000"}
            ).status_code
            == 401
        )
    assert env.post("/api/register/options", {"bootstrap_token": token}).status_code == 429
    assert env.status()["locked_out"] is True


def test_success_clears_failure_count(env: Env):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    stranger = SoftAuthenticator()
    for _ in range(2):
        for _ in range(4):
            assert env.unlock(stranger).status_code == 401
        assert env.unlock(authenticator).status_code == 200
    assert env.status()["locked_out"] is False


# ------------------------------------------------------------------------ keys


@pytest.mark.parametrize("key", ["enter", "escape", "tab", "space", "left", "right", "lock"])
def test_key_verify_sends_allowed_keys(env: Env, key: str):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    credential = env.assertion(authenticator, kind="key")
    assert env.post("/api/key/verify", {"credential": credential, "key": key}).json() == {
        "ok": True
    }
    assert env.hid.calls == [("key", key)]


@pytest.mark.parametrize(
    "key", ["delete", "ENTER", "", "f1", "enter; rm -rf /", "backspace", "up", "down"]
)
def test_key_verify_rejects_unknown_keys(env: Env, key: str):
    authenticator = SoftAuthenticator()
    env.register(authenticator)
    credential = env.assertion(authenticator, kind="key")
    response = env.post("/api/key/verify", {"credential": credential, "key": key})
    assert response.status_code == 400
    assert env.hid.calls == []


def test_key_verify_requires_valid_passkey(env: Env):
    env.register(SoftAuthenticator())
    stranger = SoftAuthenticator()
    credential = env.assertion(stranger, kind="key")
    assert (
        env.post("/api/key/verify", {"credential": credential, "key": "enter"}).status_code == 401
    )
    assert env.post("/api/key/verify", {"credential": {}, "key": "enter"}).status_code == 401
    assert env.hid.calls == []


def test_real_hid_device_supports_every_allowed_key():
    assert SPECIAL_KEYS == ("enter", "escape", "tab", "space", "left", "right", "lock")
    device = HIDDevice(dry_run=True)
    for key in SPECIAL_KEYS:
        device.send_special_key(key)
    device.wake()
    device.type_text(PASSWORD, press_enter=True)


# --------------------------------------------------------------------- leakage


@pytest.mark.parametrize("mode", ["local", "prf"])
def test_no_secret_leaks_in_responses_or_logs(env: Env, caplog, mode: str):
    caplog.set_level(logging.DEBUG)
    authenticator = SoftAuthenticator()
    token = env.vault.create_bootstrap_token()
    prf_b64 = b64u_encode(authenticator.prf_key)

    env.post("/api/register/options", {"bootstrap_token": token + "-wrong"})
    assert env.register(authenticator, mode=mode, token=token).status_code == 200
    extra = {"prf_output_b64": prf_b64} if mode == "prf" else {}
    assert env.unlock(authenticator, **extra).status_code == 200
    assert env.unlock(SoftAuthenticator(), **extra).status_code == 401
    env.post(
        "/api/key/verify", {"credential": env.assertion(authenticator, kind="key"), "key": "tab"}
    )

    # HID failures must not echo the text being typed.
    env.hid.fail = True
    failed = env.unlock(authenticator, **extra)
    assert failed.status_code == 503
    env.hid.fail = False

    # Malformed bodies: FastAPI's default 422 would echo the submitted values.
    invalid = env.post(
        "/api/register/verify",
        {"bootstrap_token": token, "credential": "not-an-object", "plaintext_secret": PASSWORD},
    )
    assert invalid.status_code == 422
    assert invalid.json() == {"detail": "invalid request body"}
    env.post("/api/unlock/verify", {"credential": [PASSWORD], "prf_output_b64": prf_b64})
    env.status()

    haystack = "\n".join(env.bodies) + "\n" + caplog.text
    assert haystack.count("ok") > 0 and "auth failure" in caplog.text  # sanity: we captured output
    for secret in (PASSWORD, token, prf_b64):
        assert secret not in haystack
    local_key = env.data_dir / "vault.key"
    if local_key.exists():
        assert b64u_encode(local_key.read_bytes()) not in haystack
        assert local_key.read_bytes().hex() not in haystack
