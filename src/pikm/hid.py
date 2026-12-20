"""USB gadget input reports for a US QWERTY host."""

import math
import os
import string
import struct
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


class HIDError(RuntimeError):
    """Input could not be encoded or delivered."""


# USB HID Usage Tables, keyboard page 0x07. Skip non-US usage 0x32.
_SHIFT = 0x02
_KEYS = {" ": (0, 0x2C)}
for start, plain, shifted in (
    (0x04, string.ascii_lowercase, string.ascii_uppercase),
    (0x1E, "1234567890", "!@#$%^&*()"),
    (0x2D, "-=[]\\", "_+{}|"),
    (0x33, ";'`,./", ':"~<>?'),
):
    for code, (lower, upper) in enumerate(zip(plain, shifted, strict=True), start):
        _KEYS[lower] = (0, code)
        _KEYS[upper] = (_SHIFT, code)

_SPECIAL = {
    "enter": (0, 0x28),
    "escape": (0, 0x29),
    "tab": (0, 0x2B),
    "space": (0, 0x2C),
    "left": (0, 0x50),
    "right": (0, 0x4F),
    "lock": (0x01 | 0x08, 0x14),  # Left Control + Left GUI + Q
}
SPECIAL_KEYS: tuple[str, ...] = tuple(_SPECIAL)


@contextmanager
def _device(path: Path) -> Iterator[int]:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        try:
            yield fd
        finally:
            os.close(fd)
    except OSError:
        raise HIDError("USB HID device unavailable or write failed") from None


def _write(fd: int, report: bytes, timeout: float = 1.0) -> None:
    # A suspended/disconnected host can leave the previous transfer pending.
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.write(fd, report) != len(report):
                raise HIDError("Incomplete USB HID write")
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise HIDError("USB HID write timed out") from None
            time.sleep(0.005)


class KeyboardHID:
    def __init__(
        self,
        path: str | Path = "/dev/hidg0",
        key_delay: float = 0.025,
        wake_delay: float = 0.8,
        dry_run: bool = False,
    ):
        self.path = Path(path)
        self.key_delay = key_delay
        self.dry_run = dry_run
        self.wake_delay = 0.0 if dry_run else wake_delay

    def is_ready(self) -> bool:
        return self.dry_run or os.access(self.path, os.W_OK)

    def _tap(self, fd: int, modifier: int, code: int) -> None:
        try:
            _write(fd, bytes((modifier, 0, code, 0, 0, 0, 0, 0)))
            time.sleep(self.key_delay)
        finally:
            _write(fd, bytes(8), timeout=3.0)
        time.sleep(self.key_delay)

    def wake(self) -> None:
        if self.dry_run:
            return
        with _device(self.path) as fd:
            self._tap(fd, _SHIFT, 0)
        if self.wake_delay > 0:
            time.sleep(self.wake_delay)

    def type_text(self, text: str, press_enter: bool = True) -> None:
        # Validate the entire input before emitting even the first report.
        if any(char not in _KEYS for char in text):
            raise HIDError("Only printable US ASCII characters are supported")
        if self.dry_run or (not text and not press_enter):
            return
        with _device(self.path) as fd:
            for char in text:
                self._tap(fd, *_KEYS[char])
            if press_enter:
                self._tap(fd, *_SPECIAL["enter"])

    def send_special_key(self, name: str) -> None:
        if name not in _SPECIAL:
            raise HIDError("Unsupported special key")
        if not self.dry_run:
            with _device(self.path) as fd:
                self._tap(fd, *_SPECIAL[name])


class PointerHID:
    def __init__(self, path: str | Path = "/dev/hidg1", dry_run: bool = False):
        self.path = Path(path)
        self.dry_run = dry_run

    def is_ready(self) -> bool:
        return self.dry_run or os.access(self.path, os.W_OK)

    def click(self, x: float, y: float, button: str = "left", double: bool = False) -> None:
        if not all(math.isfinite(v) and 0 <= v <= 1 for v in (x, y)):
            raise HIDError("Invalid pointer coordinates")
        if button not in ("left", "right"):
            raise HIDError("Invalid pointer button")
        if self.dry_run:
            return

        coords = round(x * 32767), round(y * 32767)
        up = struct.pack("<BHHb", 0, *coords, 0)
        down = struct.pack("<BHHb", 1 if button == "left" else 2, *coords, 0)
        with _device(self.path) as fd:
            for i in range(2 if double else 1):
                if i:
                    time.sleep(0.08)
                try:
                    _write(fd, up)
                    time.sleep(0.03)
                    _write(fd, down)
                    time.sleep(0.04)
                finally:
                    _write(fd, up, timeout=3.0)


DEFAULT_INHIBIT_PATH = Path("/run/pikm/inhibit")


def set_inhibit(path: Path, seconds: float = 5.0) -> None:
    # Publish a complete, readable monotonic deadline even under a 0077 umask.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            temp.write(f"{time.monotonic() + seconds:.3f}\n".encode("ascii"))
            temp.flush()
            os.fchmod(temp.fileno(), 0o644)
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def clear_inhibit(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def is_inhibited(path: Path) -> bool:
    try:
        expiry = float(path.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return False
    return math.isfinite(expiry) and expiry > time.monotonic()
