"""End-to-end tests for the PiKM web service.

WebAuthn is exercised for real: ``SoftAuthenticator`` is an in-memory P-256
passkey producing genuine attestations and signed assertions, and it seals the
password exactly as the page does (PRF output -> HKDF-SHA256 -> AES-256-GCM with
the raw credential id as AAD). Only the USB keyboard is faked.
"""

import hashlib
import json
import os
import stat
import struct
import time
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi.testclient import TestClient

from pikm import cli, passkey
from pikm.hid import MAC_STATE_TTL, is_inhibited, write_mac_state
from pikm.passkey import normalize_origin
from pikm.vault import Vault, VaultError, b64u_decode, b64u_encode
from pikm.web import create_web_app

ORIGIN = "https://pikm.example.ts.net"
RP_ID = "pikm.example.ts.net"
PASSWORD = "correct-Horse-battery-staple-42!"
HKDF_INFO = b"pikm-vault-v1/aes-256-gcm"  # must match static/index.html


class FakeKeyboard:
    dry_run = True

    def __init__(self, inhibit_path: Path) -> None:
        self.inhibit_path = inhibit_path
        self.calls: list[tuple] = []

    def is_ready(self) -> bool:
        return True

    def wake(self) -> None:
        self.calls.append(("wake",))

    def type_text(self, text: str, press_enter: bool = True) -> None:
        self.calls.append(("type", text, press_enter, is_inhibited(self.inhibit_path)))

    def lock(self) -> None:
        self.calls.append(("lock",))


class SoftAuthenticator:
    """A minimal software passkey: ES256, 'none' attestation, user verified, PRF."""

    def __init__(self, counter: int = 0, origin: str = ORIGIN) -> None:
        self.counter = counter  # 0 = no signature counter, like synced passkeys
        self.origin = origin
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.prf_output = os.urandom(32)

    def vault_key(self) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt=b"", info=HKDF_INFO).derive(self.prf_output)

    def seal(self, plaintext: str, aad: bytes | None = None) -> dict:
        iv = os.urandom(12)
        aad = self.credential_id if aad is None else aad
        ciphertext = AESGCM(self.vault_key()).encrypt(iv, plaintext.encode(), aad)
        return {"ciphertext": b64u_encode(ciphertext), "iv": b64u_encode(iv)}

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def _auth_data(self, flags: int, extra: bytes = b"") -> bytes:
        return (
            hashlib.sha256(RP_ID.encode()).digest()
            + bytes([flags])
            + struct.pack(">I", self.counter)
            + extra
        )

    def _envelope(self, response: dict) -> dict:
        cid = b64u_encode(self.credential_id)
        return {"id": cid, "rawId": cid, "type": "public-key", "response": response}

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
        client_data = self._client_data("webauthn.create", options["challenge"])
        return self._envelope(
            {
                "clientDataJSON": b64u_encode(client_data),
                "attestationObject": b64u_encode(attestation),
                "transports": [],
            }
        )

    def get(self, options: dict, bump: bool = True, user_verified: bool = True) -> dict:
        if bump and self.counter:
            self.counter += 1
        client_data = self._client_data("webauthn.get", options["challenge"])
        auth_data = self._auth_data(0x01 | (0x04 if user_verified else 0))
        signature = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return self._envelope(
            {
                "clientDataJSON": b64u_encode(client_data),
                "authenticatorData": b64u_encode(auth_data),
                "signature": b64u_encode(signature),
                "userHandle": None,
            }
        )


class Env:
    def __init__(self, tmp_path: Path, origin: str = ORIGIN) -> None:
        self.data_dir = tmp_path / "data"
        self.inhibit_path = tmp_path / "inhibit"
        self.mac_state_path = tmp_path / "mac-state.json"
        write_mac_state(self.mac_state_path, "locked")
        self.keyboard = FakeKeyboard(self.inhibit_path)
        self.app = create_web_app(
            self.data_dir, self.keyboard, origin, self.inhibit_path, self.mac_state_path
        )
        self.client = TestClient(self.app, headers={"Origin": ORIGIN})
        self.vault: Vault = self.app.state.vault
        self.auth = self.app.state.auth

    def post(self, path: str, body: dict):
        return self.client.post(path, json=body)

    def status(self) -> dict:
        return self.client.get("/api/status").json()

    def enroll(self, authenticator: SoftAuthenticator, token: str | None = None, **seal):
        token = token or self.vault.issue_bootstrap_token()
        options = self.post("/api/enroll/options", {"bootstrap_token": token})
        assert options.status_code == 200, options.text
        return self.post(
            "/api/enroll",
            {
                "bootstrap_token": token,
                "credential": authenticator.create(options.json()["options"]),
                "encrypted_secret": authenticator.seal(PASSWORD, **seal),
            },
        )

    def assertion(self, authenticator: SoftAuthenticator, action: str, **kwargs) -> dict:
        response = self.post("/api/assert/options", {"action": action})
        assert response.status_code == 200, response.text
        return authenticator.get(response.json()["options"], **kwargs)

    def unlock(self, authenticator: SoftAuthenticator, credential: dict | None = None):
        credential = credential or self.assertion(authenticator, "unlock")
        key_b64 = b64u_encode(authenticator.vault_key())
        return self.post("/api/unlock", {"credential": credential, "key_b64": key_b64})

    def typed(self) -> list[tuple]:
        return [call for call in self.keyboard.calls if call[0] == "type"]


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


@pytest.fixture
def phone(env: Env) -> SoftAuthenticator:
    authenticator = SoftAuthenticator()
    assert env.enroll(authenticator).status_code == 200
    return authenticator


# ------------------------------------------------------------ enroll and unlock


def test_prf_enrollment_and_unlock(env: Env):
    env.mac_state_path.unlink()
    assert env.status() == {
        "configured": False,
        "passkey_count": 0,
        "hid_ready": True,
        "has_bootstrap_token": False,
        "mac_state": "unknown",
        "rp_id": RP_ID,
        "origin": ORIGIN,
    }
    phone = SoftAuthenticator()
    response = env.enroll(phone)
    assert response.status_code == 200 and response.json() == {"ok": True}
    assert env.status()["configured"] and env.status()["passkey_count"] == 1

    # Disk holds one 0600 file with ciphertext only: no key file, no password, no vault key.
    assert [p.name for p in env.data_dir.iterdir()] == ["vault.json"]
    assert stat.S_IMODE(env.vault.path.stat().st_mode) == 0o600
    on_disk = env.vault.path.read_text()
    document = json.loads(on_disk)
    assert document["version"] == 2 and document["bootstrap_token_hash"] is None
    assert set(document["credentials"][0]) == {
        "credential_id",
        "public_key",
        "sign_count",
        "ciphertext",
        "iv",
    }
    assert PASSWORD not in on_disk and b64u_encode(phone.vault_key()) not in on_disk

    write_mac_state(env.mac_state_path, "locked")
    response = env.unlock(phone)
    assert response.status_code == 200 and PASSWORD not in response.text
    # Woke the host, typed the password with Enter while the pointer was inhibited.
    assert env.keyboard.calls == [("wake",), ("type", PASSWORD, True, True)]
    assert not is_inhibited(env.inhibit_path) and not env.inhibit_path.exists()


@pytest.mark.parametrize("override", [False, True])
def test_unlocked_blocks_even_pending_assertion_but_allows_lock(env: Env, phone, override):
    credential = env.assertion(phone, "unlock")
    write_mac_state(env.mac_state_path, "unlocked")
    options = {"action": "unlock", "allow_unknown": override}
    body = {
        "credential": credential,
        "key_b64": b64u_encode(phone.vault_key()),
        "allow_unknown": override,
    }
    assert env.post("/api/assert/options", options).status_code == 409
    assert env.post("/api/unlock", body).status_code == 409
    assert env.keyboard.calls == []
    assert env.post("/api/lock", {"credential": env.assertion(phone, "lock")}).status_code == 200
    assert env.keyboard.calls == [("lock",)]


@pytest.mark.parametrize("stale", [False, True])
def test_unknown_requires_explicit_override_at_both_steps(env: Env, phone, stale):
    if stale:
        env.mac_state_path.write_text(
            json.dumps(
                {
                    "state": "locked",
                    "updated": time.monotonic() - MAC_STATE_TTL - 1,
                }
            )
        )
    else:
        env.mac_state_path.unlink()
    assert env.status()["mac_state"] == "unknown"
    assert env.post("/api/assert/options", {"action": "unlock"}).status_code == 409
    options = env.post("/api/assert/options", {"action": "unlock", "allow_unknown": True})
    assert options.status_code == 200
    credential = phone.get(options.json()["options"])
    assert env.unlock(phone, credential).status_code == 409
    assert env.keyboard.calls == []
    body = {
        "credential": credential,
        "key_b64": b64u_encode(phone.vault_key()),
        "allow_unknown": True,
    }
    assert env.post("/api/unlock", body).status_code == 200
    assert len(env.typed()) == 1


def test_unlock_rechecks_after_decryption(env: Env, phone, monkeypatch):
    decrypt = env.vault.decrypt

    def decrypt_then_unlock(*args):
        password = decrypt(*args)
        write_mac_state(env.mac_state_path, "unlocked")
        return password

    monkeypatch.setattr(env.vault, "decrypt", decrypt_then_unlock)
    assert env.unlock(phone).status_code == 409
    assert env.keyboard.calls == []
    assert not env.inhibit_path.exists()


def test_unlock_rechecks_after_wake_and_clears_inhibit(env: Env, phone, monkeypatch):
    monkeypatch.setattr(
        env.keyboard, "wake", lambda: write_mac_state(env.mac_state_path, "unlocked")
    )
    assert env.unlock(phone).status_code == 409
    assert not env.typed()
    assert not env.inhibit_path.exists()


def test_unlock_needs_the_prf_key_and_the_credential_bound_aad(env: Env, phone):
    credential = env.assertion(phone, "unlock")
    wrong = b64u_encode(os.urandom(32))
    assert env.post("/api/unlock", {"credential": credential, "key_b64": wrong}).status_code == 400
    short = b64u_encode(phone.vault_key()[:16])
    credential = env.assertion(phone, "unlock")
    assert env.post("/api/unlock", {"credential": credential, "key_b64": short}).status_code == 400

    # A ciphertext sealed for a different credential id does not open under this one.
    laptop = SoftAuthenticator()
    assert env.enroll(laptop, aad=phone.credential_id).status_code == 200
    assert env.unlock(laptop).status_code == 400
    assert env.typed() == [] and not env.inhibit_path.exists()

    assert env.unlock(phone).status_code == 200  # no lockout after the failures above


def test_each_passkey_opens_only_its_own_ciphertext(env: Env, phone):
    laptop = SoftAuthenticator(counter=7)
    assert env.enroll(laptop).status_code == 200
    assert env.status()["passkey_count"] == 2
    assert env.unlock(phone).status_code == 200
    assert env.unlock(laptop).status_code == 200
    assert len(env.typed()) == 2

    credential = env.assertion(phone, "unlock")
    body = {"credential": credential, "key_b64": b64u_encode(laptop.vault_key())}
    assert env.post("/api/unlock", body).status_code == 400


def test_user_verification_is_required(env: Env, phone):
    credential = env.assertion(phone, "unlock", user_verified=False)
    assert env.unlock(phone, credential).status_code == 401
    assert env.typed() == []


# ------------------------------------------------------- action-bound challenges


def test_lock_and_unlock_assertions_are_bound_to_the_exact_action(env: Env, phone):
    credential = env.assertion(phone, "lock")
    assert env.unlock(phone, credential).status_code == 401
    assert env.keyboard.calls == []

    # The rejection above did not burn the challenge: it still works for its own action.
    assert env.post("/api/lock", {"credential": credential}).status_code == 200
    assert env.keyboard.calls == [("lock",)]

    credential = env.assertion(phone, "unlock")
    assert env.post("/api/lock", {"credential": credential}).status_code == 401
    assert env.keyboard.calls == [("lock",)]


def test_only_known_actions_are_accepted(env: Env, phone):
    for action in ("enroll", "key:lock", "space", "unlock "):
        assert env.post("/api/assert/options", {"action": action}).status_code == 400


def test_an_enrollment_challenge_cannot_authorize_an_unlock(env: Env, phone):
    token = env.vault.issue_bootstrap_token()
    options = env.post("/api/enroll/options", {"bootstrap_token": token}).json()["options"]
    assert env.unlock(phone, phone.get(options)).status_code == 401


# ------------------------------------------------------------------- replay


def test_replayed_assertion_is_rejected_by_the_spent_nonce_set(env: Env, phone):
    assert phone.counter == 0  # so only the spent-nonce set can catch the replay
    credential = env.assertion(phone, "unlock")
    assert env.unlock(phone, credential).status_code == 200
    assert env.unlock(phone, credential).status_code == 401
    assert len(env.typed()) == 1
    assert env.unlock(phone).status_code == 200  # a fresh challenge still works


def test_expired_and_forged_challenges_are_rejected(env: Env, phone, monkeypatch):
    credential = env.assertion(phone, "unlock")
    real_time = passkey.time.time
    monkeypatch.setattr(passkey.time, "time", lambda: real_time() + passkey.CHALLENGE_TTL + 1)
    assert env.unlock(phone, credential).status_code == 401
    monkeypatch.undo()

    forged = {"challenge": b64u_encode(os.urandom(40))}
    assert env.unlock(phone, phone.get(forged)).status_code == 401
    # A challenge minted by another boot (different in-RAM HMAC key) is worthless here.
    other = passkey.PasskeyAuth(env.vault, ORIGIN)
    stale = {"challenge": b64u_encode(other.issue_challenge("unlock"))}
    assert env.unlock(phone, phone.get(stale)).status_code == 401
    assert env.typed() == []


def test_signature_counter_must_advance(env: Env):
    key = SoftAuthenticator(counter=5)
    assert env.enroll(key).status_code == 200
    assert env.unlock(key).status_code == 200
    assert env.vault.get(key.credential_id).sign_count == 6
    stale = env.assertion(key, "unlock", bump=False)  # a clone re-using counter 6
    assert env.unlock(key, stale).status_code == 401
    with pytest.raises(VaultError):
        env.vault.update_sign_count(key.credential_id, 6)
    assert len(env.typed()) == 1


# --------------------------------------------------------------------- no DoS


def test_floods_allocate_nothing_and_never_lock_the_owner_out(env: Env, phone):
    credential = env.assertion(phone, "unlock")  # issued before the flood
    spent_before = dict(env.auth._spent_nonces)  # just the enrollment's nonce
    junk = {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": {}}
    forged = phone.get({"challenge": b64u_encode(os.urandom(40))})
    for credential_body in (junk, forged) * 50:
        body = {"credential": credential_body, "key_b64": b64u_encode(os.urandom(32))}
        assert env.post("/api/unlock", body).status_code == 401
        assert env.post("/api/assert/options", {"action": "unlock"}).status_code == 200
    assert env.auth._spent_nonces == spent_before  # the flood stored nothing
    assert env.unlock(phone, credential).status_code == 200
    assert len(env.auth._spent_nonces) == len(spent_before) + 1


# ------------------------------------------------------------ bootstrap token


def test_bootstrap_token_is_consumed_atomically_with_enrollment(env: Env):
    assert env.post("/api/enroll/options", {"bootstrap_token": "nope"}).status_code == 401
    token = env.vault.issue_bootstrap_token()
    (env.data_dir / "bootstrap.token").write_text(token)
    document = json.loads(env.vault.path.read_text())
    assert document["bootstrap_token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in env.vault.path.read_text()

    phone = SoftAuthenticator()
    # A valid token with a failing ceremony leaves the token usable.
    options = env.post("/api/enroll/options", {"bootstrap_token": token}).json()["options"]
    imposter = SoftAuthenticator(origin="https://evil.example")
    body = {
        "bootstrap_token": token,
        "credential": imposter.create(options),
        "encrypted_secret": imposter.seal(PASSWORD),
    }
    assert env.post("/api/enroll", body).status_code == 401
    malformed = body | {"encrypted_secret": {"ciphertext": "!", "iv": "!"}}
    assert env.post("/api/enroll", malformed).status_code == 400
    assert env.status()["has_bootstrap_token"] and env.status()["passkey_count"] == 0

    body = {
        "bootstrap_token": token,
        "credential": phone.create(options),
        "encrypted_secret": phone.seal(PASSWORD),
    }
    assert env.post("/api/enroll", body).status_code == 200
    assert not env.status()["has_bootstrap_token"]
    assert not (env.data_dir / "bootstrap.token").exists()

    # Spent: neither the same request nor a second passkey can ride on it.
    assert env.post("/api/enroll", body).status_code == 401
    assert env.post("/api/enroll/options", {"bootstrap_token": token}).status_code == 401
    assert env.status()["passkey_count"] == 1


def test_failed_write_spends_nothing(tmp_path: Path, monkeypatch):
    vault = Vault(tmp_path)
    token = vault.issue_bootstrap_token()
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        vault.enroll_credential(token, b"id", b"pk", 0, os.urandom(32), os.urandom(12))
    monkeypatch.undo()
    assert vault.verify_bootstrap_token(token) and vault.passkey_count == 0
    assert [p.name for p in tmp_path.iterdir()] == ["vault.json"]  # no temp file left behind


def test_corrupt_vault_fails_closed(env: Env, phone):
    env.vault.path.write_text('{"version": 1, "credentials": []}')
    with pytest.raises(VaultError):
        _ = env.vault.credentials
    assert env.client.get("/api/status").status_code == 500
    assert env.post("/api/assert/options", {"action": "unlock"}).status_code == 500
    with pytest.raises(VaultError):
        env.vault.issue_bootstrap_token()  # never overwrites what it cannot read
    env.vault.reset()
    assert env.status()["configured"] is False


# ------------------------------------------------------------ origin and HTTP


def test_default_ports_are_stripped_from_the_origin(tmp_path: Path):
    assert normalize_origin("https://pikm.example.ts.net:443") == ORIGIN
    assert normalize_origin("HTTPS://PiKM.Example.ts.net/") == ORIGIN
    assert normalize_origin("https://pikm.example.ts.net:8443") == ORIGIN + ":8443"
    assert normalize_origin("http://localhost:80") == "http://localhost"
    assert normalize_origin("http://127.0.0.1:8787") == "http://127.0.0.1:8787"
    assert normalize_origin(None) == passkey.DEFAULT_ORIGIN
    for bad in (
        "http://pikm.example.ts.net",
        "https://pikm.example.ts.net/app",
        "https://pikm.example.ts.net?x=1",
        "https://user:pw@pikm.example.ts.net",
        "https://pikm.example.ts.net:notaport",
        "ftp://localhost",
        "pikm.example.ts.net",
    ):
        with pytest.raises(ValueError):
            normalize_origin(bad)

    env = Env(tmp_path, origin=ORIGIN + ":443")
    assert env.status()["origin"] == ORIGIN and env.status()["rp_id"] == RP_ID
    phone = SoftAuthenticator()  # the browser reports the port-less origin
    assert env.enroll(phone).status_code == 200
    assert env.unlock(phone).status_code == 200


def test_posts_require_the_exact_origin(env: Env, phone):
    for headers in ({"Origin": "https://evil.example"}, {"Origin": ORIGIN + ":443"}, {}):
        client = TestClient(env.app, headers=headers)
        response = client.post("/api/assert/options", json={"action": "unlock"})
        assert response.status_code == 403
        assert response.headers["x-content-type-options"] == "nosniff"


def test_security_headers_sanitized_errors_and_no_docs(env: Env):
    api = env.client.get("/api/status")
    assert api.headers["cache-control"] == "no-store"
    assert api.headers["x-content-type-options"] == "nosniff"
    assert api.headers["x-frame-options"] == "DENY"
    assert env.client.get("/").headers["x-frame-options"] == "DENY"

    secret = "super-secret-token"
    response = env.post("/api/enroll", {"bootstrap_token": secret, "credential": "not-a-dict"})
    assert response.status_code == 422
    assert response.json() == {"detail": "invalid request body"} and secret not in response.text

    for path in ("/docs", "/redoc", "/openapi.json"):
        assert env.client.get(path).status_code == 404


# ------------------------------------------------------------------------ CLI


def test_cli_tokens_and_reset(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PIKM_DATA_DIR", str(tmp_path))
    vault = Vault()

    cli.main(["new-token"])
    printed = capsys.readouterr().out.strip()
    assert vault.verify_bootstrap_token(printed)

    token_file = tmp_path / "bootstrap.token"
    cli.main(["new-token", "--write-file", str(token_file)])
    assert capsys.readouterr().out == ""  # never echoed when written to a file
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert vault.verify_bootstrap_token(token_file.read_text().strip())
    assert not vault.verify_bootstrap_token(printed)  # the newer token replaced it

    hash_file, agent_file = tmp_path / "agent-token.sha256", tmp_path / "agent.token"
    cli.main(["agent-token", "--hash-file", str(hash_file), "--write-file", str(agent_file)])
    assert capsys.readouterr().out == ""
    assert stat.S_IMODE(hash_file.stat().st_mode) == 0o640
    assert stat.S_IMODE(agent_file.stat().st_mode) == 0o600
    agent_token = agent_file.read_text().strip()
    assert len(b64u_decode(agent_token)) == 32
    assert hash_file.read_text().strip() == hashlib.sha256(agent_token.encode()).hexdigest()

    cli.main(["agent-token", "--hash-file", str(hash_file)])
    rotated = capsys.readouterr().out.strip()
    assert hash_file.read_text().strip() == hashlib.sha256(rotated.encode()).hexdigest()

    cli.main(["reset"])
    assert not vault.path.exists() and not token_file.exists()
    assert not vault.has_bootstrap_token
