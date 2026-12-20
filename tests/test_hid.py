import subprocess
from pathlib import Path

import pytest

from pikey import hid
from pikey.hid import SPECIAL_KEYS, HIDDevice, HIDError


@pytest.fixture
def device(tmp_path):
    keyboard = tmp_path / "keyboard"
    mouse = tmp_path / "mouse"
    keyboard.touch()
    mouse.touch()
    return HIDDevice(keyboard, mouse, key_delay=0)


def key(code, modifier=0):
    return bytes([modifier, 0, code, 0, 0, 0, 0, 0]) + bytes(8)


# Expected usages indexed by ASCII code, independent of the driver's layout.
@pytest.mark.parametrize(
    "start, usages, shifted",
    [
        (32, "2c 1e 34 20 21 22 24 34 26 27 25 2e 36 2d 37 38", '!"#$%&()*+'),
        (48, "27 1e 1f 20 21 22 23 24 25 26 33 33 36 2e 37 38", ":<>?"),
        (64, "1f 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12", "@ABCDEFGHIJKLMNO"),
        (80, "13 14 15 16 17 18 19 1a 1b 1c 1d 2f 31 30 23 2d", "PQRSTUVWXYZ^_"),
        (96, "35 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12", ""),
        (112, "13 14 15 16 17 18 19 1a 1b 1c 1d 2f 31 30 35", "{|}~"),
    ],
)
def test_printable_ascii(device, start, usages, shifted):
    codes = bytes.fromhex(usages)
    chars = "".join(map(chr, range(start, start + len(codes))))
    device.type_text(chars, press_enter=False)
    assert device.kbd_path.read_bytes() == b"".join(
        key(code, 2 if char in shifted else 0) for char, code in zip(chars, codes, strict=True)
    )


def test_repeat_and_submit(device, monkeypatch):
    delays = []
    monkeypatch.setattr(hid.time, "sleep", delays.append)
    device.key_delay = 0.025
    device.type_text("aa")
    assert device.kbd_path.read_bytes() == key(4) * 2 + key(40)
    assert delays == [0.025] * 6


@pytest.mark.parametrize("invalid", ["é", "🙂", "\n", "\r", "\t", "\x00", "\x7f"])
def test_reject_before_writing(device, invalid, capsys, caplog):
    with pytest.raises(HIDError, match="printable US ASCII") as error:
        device.type_text("private-prefix" + invalid)
    assert device.kbd_path.read_bytes() == b""
    assert "private-prefix" not in str(error.value) + str(capsys.readouterr()) + caplog.text
    assert error.value.__context__ is None


@pytest.mark.parametrize(
    "name, code",
    [
        ("enter", 40),
        ("escape", 41),
        ("tab", 43),
        ("space", 44),
        ("right", 79),
        ("left", 80),
        ("lock", 20),
    ],
)
def test_special(device, name, code):
    device.send_special_key(name)
    assert device.kbd_path.read_bytes() == key(code, 9 if name == "lock" else 0)


@pytest.mark.parametrize("mouse", [True, False])
def test_wake(device, mouse, monkeypatch):
    delays = []
    monkeypatch.setattr(hid.time, "sleep", delays.append)
    if not mouse:
        device.mouse_path.unlink()
    device.wake()
    assert delays == [0, 0, 0.8]
    assert device.kbd_path.read_bytes() == key(0, 2)
    if mouse:
        assert device.mouse_path.read_bytes() == bytes([0, 1, 0, 0, 0, 255, 0, 0])


def test_special_keys(device):
    assert SPECIAL_KEYS == ("enter", "escape", "tab", "space", "left", "right", "lock")
    for name in ("backspace", "up", "down"):
        with pytest.raises(HIDError, match="Unsupported special key"):
            device.send_special_key(name)
    assert device.kbd_path.read_bytes() == b""


@pytest.mark.parametrize("delay", [0, 0.35])
def test_custom_wake_delay(device, delay, monkeypatch):
    delays = []
    monkeypatch.setattr(hid.time, "sleep", delays.append)
    HIDDevice(device.kbd_path, device.mouse_path, key_delay=0, wake_delay=delay).wake()
    assert delays == [0, 0] + ([delay] if delay else [])


@pytest.mark.parametrize("short", [True, False])
def test_release_on_failed_press(device, monkeypatch, short):
    reports = []

    def fail_once(fd, report):
        reports.append(report)
        if len(reports) == 1:
            if short:
                return len(report) - 1
            raise OSError("device disconnected")
        return len(report)

    monkeypatch.setattr(hid.os, "write", fail_once)
    with pytest.raises(HIDError) as error:
        device.type_text("private-prefix")
    assert "private-prefix" not in str(error.value)
    assert len(reports) == 2
    assert reports[-1] == bytes(8)


def test_ready_and_dry_run(device, monkeypatch):
    assert device.is_ready()
    device.kbd_path.unlink()
    device.mouse_path.unlink()
    assert not device.is_ready()
    with pytest.raises(HIDError):
        device.type_text("a")
    device = HIDDevice(device.kbd_path, device.mouse_path, dry_run=True)
    delays = []
    monkeypatch.setattr(hid.time, "sleep", delays.append)
    assert device.is_ready()
    device.wake()
    device.type_text("a")
    device.send_special_key("lock")
    assert delays == []
    with pytest.raises(HIDError):
        device.type_text("é")
    with pytest.raises(HIDError):
        device.send_special_key("unknown")
    assert not device.kbd_path.exists() and not device.mouse_path.exists()


@pytest.mark.parametrize("script", ["setup-pi.sh", "setup-usb-gadget.sh"])
def test_shell_syntax(script):
    subprocess.run(
        ["bash", "-n", Path(__file__).resolve().parents[1] / "scripts" / script], check=True
    )
