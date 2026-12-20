"""USB gadget input reports for a US QWERTY host."""

import os
import string
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock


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
    "backspace": (0, 0x2A),
    "tab": (0, 0x2B),
    "space": (0, 0x2C),
    "right": (0, 0x4F),
    "left": (0, 0x50),
    "down": (0, 0x51),
    "up": (0, 0x52),
    "lock": (0x01 | 0x08, 0x14),  # Left Control + Left GUI + Q
}
_BUTTONS = {"left": 1, "right": 2, "middle": 4}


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


class HIDDevice:
    def __init__(
        self,
        kbd_path: str | Path = "/dev/hidg0",
        mouse_path: str | Path = "/dev/hidg1",
        key_delay: float = 0.025,
        dry_run: bool = False,
    ):
        self.kbd_path = Path(kbd_path)
        self.mouse_path = Path(mouse_path)
        self.key_delay = key_delay
        self.dry_run = dry_run
        self._lock = Lock()

    def is_ready(self) -> bool:
        return self.dry_run or os.access(self.kbd_path, os.W_OK)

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
        with self._lock:
            if self.mouse_path.exists():
                try:
                    with _device(self.mouse_path) as fd:
                        _write(fd, bytes((0, 1, 0, 0)))
                        _write(fd, bytes((0, 255, 0, 0)))
                except HIDError:
                    pass  # The optional mouse must never prevent the keyboard wake.
            with _device(self.kbd_path) as fd:
                self._tap(fd, _SHIFT, 0)

    def type_text(self, text: str, press_enter: bool = True) -> None:
        # Validate the entire input before emitting even the first report.
        if any(char not in _KEYS for char in text):
            raise HIDError("Only printable US ASCII characters are supported")
        if self.dry_run or (not text and not press_enter):
            return
        with self._lock, _device(self.kbd_path) as fd:
            for char in text:
                self._tap(fd, *_KEYS[char])
            if press_enter:
                self._tap(fd, *_SPECIAL["enter"])

    def send_special_key(self, name: str) -> None:
        if name not in _SPECIAL:
            raise HIDError("Unsupported special key")
        if not self.dry_run:
            with self._lock, _device(self.kbd_path) as fd:
                self._tap(fd, *_SPECIAL[name])

    def mouse_click(self, dx: int = 0, dy: int = 0, button: str = "left") -> None:
        if button not in _BUTTONS:
            raise HIDError("Unsupported mouse button")
        if self.dry_run:
            return
        with self._lock, _device(self.mouse_path) as fd:
            try:
                while dx or dy:
                    x, y = max(-127, min(127, dx)), max(-127, min(127, dy))
                    _write(fd, bytes((0, x & 255, y & 255, 0)))
                    dx -= x
                    dy -= y
                _write(fd, bytes((_BUTTONS[button], 0, 0, 0)))
                time.sleep(self.key_delay)
            finally:
                _write(fd, bytes(4))
