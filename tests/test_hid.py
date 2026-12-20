import re
import struct
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from pikm import hid

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def device(tmp_path, monkeypatch):
    path = tmp_path / "hidg"
    path.touch()
    monkeypatch.setattr(hid.time, "sleep", Mock())
    return path


def test_keyboard(device):
    keyboard = hid.KeyboardHID(device)
    assert keyboard.is_ready()
    keyboard.type_text("aZ!0|~ ?")
    expected = [(0, 4), (2, 29), (2, 30), (0, 39), (2, 49), (2, 53), (0, 44), (2, 56), (0, 40)]
    assert device.read_bytes() == b"".join(
        bytes([mod, 0, key]) + bytes(13) for mod, key in expected
    )
    keyboard.type_text("".join(map(chr, range(32, 127))), press_enter=False)
    assert device.stat().st_size == 95 * 16


@pytest.mark.parametrize("suffix", ["\n", "\t", "\0", "\x7f", "é"])
def test_validate_before_typing(device, suffix):
    with pytest.raises(hid.HIDError) as exc:
        hid.KeyboardHID(device).type_text("sensitive" + suffix)
    assert "sensitive" not in str(exc.value)
    assert device.read_bytes() == b""


def test_wake_and_specials(device):
    keyboard = hid.KeyboardHID(device)
    keyboard.wake()
    assert device.read_bytes() == b"\x02" + bytes(15)
    hid.time.sleep.assert_called_with(0.8)
    assert hid.SPECIAL_KEYS == ("enter", "escape", "tab", "space", "left", "right", "lock")
    for name, key in zip(hid.SPECIAL_KEYS, [40, 41, 43, 44, 80, 79, 20], strict=True):
        keyboard.send_special_key(name)
        assert device.read_bytes() == bytes([9 if name == "lock" else 0, 0, key]) + bytes(13)
    with pytest.raises(hid.HIDError):
        keyboard.send_special_key("delete")


@pytest.mark.parametrize("button,mask,double", [("left", 1, False), ("right", 2, True)])
@pytest.mark.parametrize("x,value", [(0.0, 0), (0.5, 16384), (1.0, 32767)])
def test_absolute_pointer(device, x, value, button, mask, double):
    hid.PointerHID(device).click(x, 0.5, button, double)
    reports = list(struct.iter_unpack("<BHHb", device.read_bytes()))
    assert reports == [(b, value, 16384, 0) for b in [0, mask, 0]] * (2 if double else 1)
    delays = [call.args[0] for call in hid.time.sleep.call_args_list]
    assert delays == [0.03, 0.04] + ([0.08, 0.03, 0.04] if double else [])


@pytest.mark.parametrize("bad", [-0.1, 1.1, float("nan"), float("inf"), -float("inf")])
def test_pointer_validation(bad):
    pointer = hid.PointerHID(dry_run=True)
    for args in [(bad, 0), (0, bad), (0, 0, "middle")]:
        with pytest.raises(hid.HIDError):
            pointer.click(*args)


def test_dry_run(device):
    keyboard = hid.KeyboardHID(device, dry_run=True)
    keyboard.wake()
    keyboard.type_text("abc")
    keyboard.send_special_key("lock")
    hid.PointerHID(device, dry_run=True).click(1, 1, double=True)
    assert device.read_bytes() == b""
    hid.time.sleep.assert_not_called()


@pytest.mark.parametrize("pointer", [False, True])
def test_release_on_failed_press(device, monkeypatch, pointer):
    write = Mock(side_effect=([None] if pointer else []) + [OSError(), None])
    monkeypatch.setattr(hid, "_write", write)
    with pytest.raises(hid.HIDError):
        if pointer:
            hid.PointerHID(device).click(1, 0)
        else:
            hid.KeyboardHID(device).type_text("x")
    release = write.call_args
    assert release.args[1] == (struct.pack("<BHHb", 0, 32767, 0, 0) if pointer else bytes(8))
    assert release.kwargs == {"timeout": 3.0}


def test_nonblocking_deadline(device, monkeypatch):
    monkeypatch.setattr(hid.os, "write", Mock(side_effect=BlockingIOError()))
    monkeypatch.setattr(hid.time, "monotonic", Mock(side_effect=[0, 0.5, 1, 1, 3, 4]))
    with pytest.raises(hid.HIDError, match="timed out"):
        hid.KeyboardHID(device).wake()
    assert hid.os.write.call_count == 4


def test_inhibit(tmp_path, monkeypatch):
    path = tmp_path / "inhibit"
    assert not hid.is_inhibited(path)
    monkeypatch.setattr(hid.time, "monotonic", lambda: 100)
    hid.set_inhibit(path)
    assert path.read_text() == "105.000\n"
    assert path.stat().st_mode & 0o777 == 0o644
    assert hid.is_inhibited(path)
    hid.set_inhibit(path, 0)
    assert not hid.is_inhibited(path)
    for corrupt in [b"oops", b"\xff", b"inf", b"NaN"]:
        path.write_bytes(corrupt)
        assert not hid.is_inhibited(path)
    hid.clear_inhibit(path)
    hid.clear_inhibit(path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("script", ["install.sh", "usb-gadget.sh"])
def test_bash_syntax(script):
    subprocess.run(["bash", "-n", ROOT / "scripts" / script], check=True)


def test_descriptors():
    script = (ROOT / "scripts/usb-gadget.sh").read_text()
    keyboard, mouse = re.findall(r"<<'HEX'\n(.*?)\nHEX", script, re.DOTALL)
    assert len(bytes.fromhex(keyboard)) == 63
    assert bytes.fromhex(mouse) == bytes.fromhex(
        "05010902a1010901a10005091901290815002501950875018102050109300931"
        "16000026ff7f75109502810209381581257f750895018106c0c0"
    )


@pytest.mark.parametrize("role,user,device", [("web", "pikm", 0), ("agent", "pikm-agent", 1)])
def test_service_isolation(role, user, device):
    unit = (ROOT / f"systemd/pikm-{role}.service").read_text().splitlines()
    assert f"User={user}" in unit
    assert f"Group={user}" in unit
    assert "DevicePolicy=closed" in unit
    assert [line for line in unit if line.startswith("DeviceAllow=")] == [
        f"DeviceAllow=/dev/hidg{device} rw"
    ]
    assert "ProtectSystem=strict" in unit
    if role == "web":
        assert "RuntimeDirectory=pikm" in unit
        assert "RuntimeDirectoryMode=0755" in unit
    else:
        assert not any(line.startswith(("RuntimeDirectory=", "ReadWritePaths=")) for line in unit)
