import hashlib
import subprocess
import sys
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from pikm.agent import create_agent_app
from pikm.hid import HIDError, PointerHID, clear_inhibit, set_inhibit

AUTH = {"Authorization": "Bearer test-token"}
BODY = {"x": 0.5, "y": 0.75}


@pytest.fixture
def api(tmp_path):
    token = tmp_path / "token"
    token.write_text(hashlib.sha256(b"test-token").hexdigest() + "\n")
    pointer = Mock(spec=PointerHID)
    pointer.is_ready.return_value = True
    clock = Mock(return_value=0.0)
    app = create_agent_app(pointer, token, tmp_path / "inhibit", tmp_path / "mac-state.json", clock=clock)
    with TestClient(app) as client:
        yield client, pointer, clock


def test_health_and_no_docs(api):
    client, _, _ = api
    assert client.get("/health").json() == {"hid_ready": True}
    for path in ["/docs", "/redoc", "/openapi.json", "/health/", "/"]:
        response = client.get(path)
        assert response.status_code == 404
        assert response.headers["content-type"] == "application/json"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("origin", ["", "null", "https://example.org"])
def test_browser_requests(api, origin):
    client, pointer, _ = api
    for method, path in [("GET", "/health"), ("POST", "/click"), ("OPTIONS", "/")]:
        response = client.request(method, path, headers={**AUTH, "Origin": origin})
        assert response.status_code == 403
        assert response.json() == {"detail": "browser origins are not allowed"}
        assert response.headers["cache-control"] == "no-store"
    pointer.click.assert_not_called()


def test_bearer_and_rotation(api, tmp_path):
    client, pointer, _ = api
    for header in ["", "Basic test-token", "Bearer wrong", "Bearer ", "Bearer  test-token"]:
        assert (
            client.post("/click", headers={"Authorization": header}, json=BODY).status_code == 401
        )
    response = client.post("/click", headers=AUTH, json=BODY)
    assert response.status_code == 200
    assert response.json() == {"ok": True}
    pointer.click.assert_called_once_with(0.5, 0.75, button="left", double=False)
    token = tmp_path / "token"
    token.write_bytes(b"\xff")
    assert client.post("/click", headers=AUTH, json=BODY).status_code == 401
    token.unlink()
    assert client.post("/click", headers=AUTH, json=BODY).status_code == 401
    pointer.click.assert_called_once()


def test_inhibit(api, tmp_path):
    client, pointer, _ = api
    set_inhibit(tmp_path / "inhibit")
    response = client.post("/click", headers=AUTH, json=BODY)
    assert response.status_code == 423
    assert response.json() == {"detail": "unlock in progress"}
    pointer.click.assert_not_called()
    clear_inhibit(tmp_path / "inhibit")
    assert client.post("/click", headers=AUTH, json=BODY).status_code == 200


def test_rate_limit(api):
    client, pointer, clock = api
    for _ in range(4):
        assert client.post("/click", headers=AUTH, json={**BODY, "double": True}).status_code == 200
    response = client.post("/click", headers=AUTH, json=BODY)
    assert response.status_code == 429
    assert response.json() == {"detail": "rate limit exceeded"}
    clock.return_value = 0.25
    assert client.post("/click", headers=AUTH, json=BODY).status_code == 200
    assert client.post("/click", headers=AUTH, json=BODY).status_code == 429
    assert pointer.click.call_count == 5


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity", "-1", "1.01", '"sensitive"'])
def test_invalid_coordinates(api, value):
    client, pointer, _ = api
    response = client.post(
        "/click",
        headers={**AUTH, "Content-Type": "application/json"},
        content='{"x":' + value + ',"y":0}',
    )
    assert response.status_code == 422
    assert response.json() == {"detail": "invalid request body"}
    pointer.click.assert_not_called()


def test_hid_error(api):
    client, pointer, _ = api
    pointer.click.side_effect = HIDError("private")
    response = client.post("/click", headers=AUTH, json=BODY)
    assert response.status_code == 503
    assert "private" not in response.text


def test_import_boundary():
    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, pikm.agent; "
                "assert not {'pikm.web','pikm.vault','pikm.passkey'}.intersection(sys.modules)"
            ),
        ],
        check=True,
    )


def test_unexpected_failure_stays_json():
    pointer = Mock(spec=PointerHID)
    pointer.is_ready.side_effect = RuntimeError("private")
    with TestClient(create_agent_app(pointer), raise_server_exceptions=False) as client:
        response = client.get("/health")
    assert response.status_code == 500
    assert response.json() == {"detail": "internal server error"}
    assert response.headers["cache-control"] == "no-store"


def test_mac_state_reporting(api, tmp_path):
    client, _, _ = api
    state_file = tmp_path / "mac-state.json"
    assert client.post("/state", json={"state": "locked"}).status_code == 401
    assert client.post("/state", headers=AUTH, json={"state": "sleeping"}).status_code == 422
    assert client.post("/state", headers=AUTH, json={"state": "locked"}).status_code == 200
    assert state_file.stat().st_mode & 0o777 == 0o644
    from pikm.hid import read_mac_state

    assert read_mac_state(state_file) == "locked"
    assert client.post("/state", headers=AUTH, json={"state": "unlocked"}).status_code == 200
    assert read_mac_state(state_file) == "unlocked"
