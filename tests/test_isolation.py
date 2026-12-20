"""The agent pointer service must share nothing with the unlock path.

A stolen agent token, or a bug in the agent, may click; it must never be able to
reach the vault, a passkey ceremony, or the keyboard.
"""

import ast
import os
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

import pikm
from pikm.agent import create_agent_app
from pikm.hid import PointerHID

PACKAGE = Path(pikm.__file__ or "").parent
FORBIDDEN = {"vault", "passkey", "web", "cli"}


def _pikm_imports(module: str) -> set[str]:
    """Sibling ``pikm`` modules imported anywhere in ``module``'s source."""
    found: set[str] = set()
    for node in ast.walk(ast.parse((PACKAGE / f"{module}.py").read_text())):
        module_name = getattr(node, "module", None) or ""
        if isinstance(node, ast.ImportFrom) and (node.level or module_name.startswith("pikm")):
            name = module_name.removeprefix("pikm").lstrip(".")
            found.update([name.split(".")[0]] if name else [alias.name for alias in node.names])
        elif isinstance(node, ast.Import):
            found.update(
                alias.name.split(".")[1] for alias in node.names if alias.name.startswith("pikm.")
            )
    return found


def test_agent_source_imports_only_hid():
    assert _pikm_imports("agent") == {"hid"}
    assert _pikm_imports("hid") == set()


def test_importing_the_agent_never_loads_the_unlock_path():
    code = (
        "import sys, pikm.agent; pikm.agent.create_agent_app(); "
        "print(*sorted(m for m in sys.modules if m.startswith('pikm.')))"
    )
    loaded = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.split()
    assert loaded == ["pikm.agent", "pikm.hid"]
    assert not {f"pikm.{name}" for name in FORBIDDEN} & set(loaded)


def test_agent_exposes_no_unlock_key_or_enroll_routes(tmp_path: Path):
    app = create_agent_app(PointerHID(dry_run=True), tmp_path / "hash", tmp_path / "inhibit")
    assert {route.path for route in app.routes} == {"/health", "/click", "/state"}

    client = TestClient(app)
    for path in (
        "/api/unlock",
        "/api/lock",
        "/api/enroll",
        "/api/enroll/options",
        "/api/assert/options",
        "/api/status",
        "/unlock",
        "/key",
        "/enroll",
        "/",
    ):
        assert client.post(path, json={}).status_code == 404, path
    assert "KeyboardHID" not in (PACKAGE / "agent.py").read_text()


def test_installer_and_cli_write_private_token_files(tmp_path):
    install_sh = (PACKAGE.parent.parent / "scripts" / "install.sh").read_text()
    assert 'new-token --write-file /var/lib/pikm/bootstrap.token' in install_sh
    assert 'agent-token --write-file /var/lib/pikm/agent.token' in install_sh

    data_dir = tmp_path / "data"
    bootstrap_file = tmp_path / "bootstrap.token"
    agent_file = tmp_path / "agent.token"
    hash_file = tmp_path / "agent-token.sha256"

    env = {**os.environ, "PIKM_DATA_DIR": str(data_dir)}
    for args in (
        ["new-token", "--write-file", str(bootstrap_file)],
        ["agent-token", "--hash-file", str(hash_file), "--write-file", str(agent_file)],
    ):
        res = subprocess.run(
            [sys.executable, "-m", "pikm.cli", *args],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        assert res.stdout == ""

    assert (data_dir / "vault.json").stat().st_size > 0
    assert bootstrap_file.stat().st_size > 0
    assert (bootstrap_file.stat().st_mode & 0o777) == 0o600
    assert agent_file.stat().st_size > 0
    assert (agent_file.stat().st_mode & 0o777) == 0o600
    assert hash_file.stat().st_size > 0
