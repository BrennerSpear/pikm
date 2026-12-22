# PiKM (Pi Keyboard & Mouse)

**Turn a $15 Raspberry Pi Zero 2 W into a Passkey-gated USB keyboard and token-scoped USB mouse for your headless Mac.**

- **Human lane (`:443`):** Unlock your Mac's Lock Screen or FileVault pre-boot from your iPhone with **Face ID / Passkey PRF**. No decryption key ever touches the Pi's SD card.
- **Agent lane (`:8443`):** Let AI agents on your unlocked Mac trigger physical USB mouse clicks (`POST /click`) to approve macOS TCC (`Privacy & Security`) prompts that block synthetic input, with zero access to your password, keyboard, or unlock service.

![PiKM Architecture](docs/architecture.png)

---

## How It Works

macOS blocks software input (`CGEventPost`, AppleScript, Accessibility) on the Lock Screen and TCC security prompts, and at FileVault pre-boot macOS hasn't booted yet. Those surfaces require a **physical USB HID device**.

Plugged into a Mac's USB-C port with one data cable, PiKM runs Linux USB gadget mode (`libcomposite`) exposing two separate hardware interfaces owned by **two OS-isolated daemons**:

| Daemon | Unix User | Tailscale Port | USB Device | Auth | Capability |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`pikm-web`** | `pikm` | `:443` | `/dev/hidg0` (Boot Keyboard) | WebAuthn Passkey (PRF required) | Unlock Mac + Lock Mac (`Ctrl+Cmd+Q`) |
| **`pikm-agent`** | `pikm-agent` | `:8443` | `/dev/hidg1` (Absolute Mouse `0–32767`) | Scoped Bearer Token (SHA-256 hashed) | `POST /click` at normalized `(x, y)` coordinates — no vault or keyboard access |

During a human unlock, `pikm-web` writes a short-lived one-way inhibit flag so `pikm-agent` yields (`423 Locked`) and never steals focus mid-password.

---

## Phone Interface

| First-Time Passkey Enrollment | Daily Face ID Unlock & Lock |
| :---: | :---: |
| ![PiKM Enrollment UI](docs/ui-enroll.png) | ![PiKM Unlock UI](docs/ui-unlock.png) |

---

## Hardware Needed (~$15–$40)

1. **[Raspberry Pi Zero 2 W (Board Only, no headers needed)](https://shop.pimoroni.com/en-us/products/raspberry-pi-zero-2-w?variant=39493046075475)** + any microSD card (8 GB+).
   - *Stock & pricing note (as of Dec 22, 2026):* Official MSRP is $15, and US authorized resellers (Adafruit, PiShop.us, SparkFun, Micro Center) list the bare board around $15–$20 when in stock. We link Pimoroni (an official UK reseller) because it was the only shop not sold out or marked up 3x+ (e.g., ~$68 on Amazon). Board is $16 (limit 1/customer), plus ~$24.33 UK→US International Tracked shipping & pre-paid duties (~$40.33 total landed to NYC/SF). Check [raspberrypi.com](https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/) or local Micro Center stock first if you want to avoid international shipping.
2. **One short data-capable micro-USB to USB-C cable** (e.g. [Cable Matters Braided USB-C to Micro-USB, 480 Mbps](https://www.amazon.com/dp/B00UUBRX0Y)) — plug into the Pi's **`USB`** port (**inner** micro-USB port, *not* the outer `PWR` port, which has no data lines) and into a USB-C port on your Mac. One cable powers the Pi (~1 W) and carries both USB HID devices.

> **First-plug macOS check:** Plug the Pi in while your Mac is **unlocked** (or set *System Settings → Privacy & Security → Allow accessories to connect → Always*). If *Keyboard Setup Assistant* opens, choose **ANSI (US)** — PiKM types printable US ASCII using a US QWERTY keymap.

> **No microSD card reader?** Unplug the Pi, **remove the microSD card**, and plug the bare Pi's inner `USB` port into your Mac so it enumerates as `BCM2710 Boot`. Run [`rpiboot`](https://github.com/raspberrypi/usbboot) with `mass-storage-gadget64` to boot a live Linux image into the Pi's RAM over USB, slide the card back in while plugged in, and configure Wi-Fi/SSH or re-flash directly from your Mac.

---

## Fastest Setup: Paste This Repo to Your Agent

1. Flash **Raspberry Pi OS Lite (64-bit)** onto the microSD card with [Raspberry Pi Imager](https://www.raspberrypi.com/software/) (enable Wi-Fi + SSH **with your Mac's SSH public key**). Requires a free [Tailscale](https://tailscale.com/) tailnet with MagicDNS and HTTPS Certificates enabled.
2. Plug the Pi's **`USB`** (inner data) port into your unlocked Mac.
3. Paste this prompt into your coding agent (Claude Code, Codex, Antigravity, etc.):
   ```text
   Set up https://github.com/BrennerSpear/pikm on my Raspberry Pi Zero 2 W at <user>@<pi-host>.
   ```

Your agent follows [`AGENTS.md`](./AGENTS.md) to configure the USB gadget, install both isolated `systemd` services, enable Tailscale HTTPS (`:443` + `:8443`), place the scoped agent click token on your Mac, and hand you the private enrollment URL without ever asking for your Mac password or bootstrap token in chat.

---

## Phone Setup (iPhone Face ID Unlock)

1. In your own SSH terminal on the Pi, copy the one-time bootstrap token:
   ```bash
   sudo cat /var/lib/pikm/bootstrap.token
   ```
2. With **Tailscale** active on your iPhone (iOS 18+ Safari) or another Mac (macOS 15+ Safari/Chrome), open `https://<pi-name>.<tailnet>.ts.net`.
3. Paste the bootstrap token, type your Mac login password directly into the page, and tap **Enroll Passkey & Seal Password** (Face ID prompts twice on iOS 18+: once to create the passkey, once to derive the PRF encryption key).
4. Tap **Share → Add to Home Screen** on iPhone. If you enroll with **Apple Passkeys** (with iCloud Keychain enabled on the same Apple Account), your passkey syncs automatically across PRF-compatible Apple devices (iOS 18+ / macOS 15+) without separate enrollment per device.
5. **Revoke your headless Mac's SSH access to the Pi** (first add an SSH key from another device you own, such as a laptop or phone SSH client, for future maintenance; then remove the headless Mac's key from `~/.ssh/authorized_keys` on the Pi). As long as the Mac can SSH into the Pi with `sudo`, a compromised agent on the Mac could bypass the isolation, write directly to `/dev/hidg0`, or intercept the password in RAM during unlock. Revoking SSH locks in the hardware trust boundary.

---

## Agent Hardware Click API (`POST :8443/click`)

Agents on your unlocked Mac can click macOS TCC permission popups using `[0.0, 1.0]` coordinates normalized to a full-screen capture (`pixel_x / screen_width`, `pixel_y / screen_height`):

```bash
curl -fsS -X POST "https://<pi-name>.<tailnet>.ts.net:8443/click" \
  -H "Authorization: Bearer $(cat ~/.config/pikm/agent-token)" \
  -H "Content-Type: application/json" \
  -d '{"x": 0.62, "y": 0.58, "button": "left", "double": false}'
```

### Optional: Live Mac Lock-State Indicator

USB HID is one-way, so the Pi cannot read lock state over USB alone. If you want the phone UI to show **Mac Locked** / **Mac Unlocked**, install the optional macOS LaunchAgent on your Mac (uses only stock `/usr/bin/python3` + `ioreg`, no permissions needed):

```bash
./mac/install-mac-state-agent.sh "https://<pi-name>.<tailnet>.ts.net:8443"
```

It reports `POST :8443/state` (`locked` / `unlocked`) to `pikm-agent`, which publishes a read-only status file for `pikm-web`. Treat it as a convenience indicator, not a security guarantee (it runs on the Mac itself).

---

## Security Model & Honest Limits

- **No decryption key on disk (PRF-only):** Your browser derives a 256-bit AES-GCM key via HKDF-SHA256 from your Passkey's WebAuthn PRF output (`pikm-vault-v1`) and encrypts your password with your credential ID as authenticated data (AAD); the Pi stores only ciphertext, IV, and public key in `/var/lib/pikm/vault.json` (`0600`). At unlock time, the Pi decrypts in RAM solely to emit USB keystrokes and never persists the key.
- **OS-enforced boundary between Human and Agent:** `pikm-web` (`uid=pikm`) has exclusive access to `/dev/hidg0` and `/var/lib/pikm`; `pikm-agent` (`uid=pikm-agent`) can only access `/dev/hidg1`, runs JSON-only (rejecting browser `Origin` headers), and never imports vault or WebAuthn code. Once you revoke setup-agent SSH access to the Pi (and optionally restrict Mac → Pi to `:8443` via Tailscale ACLs), a compromised agent on the Mac cannot unlock the Mac, read ciphertext, or press keyboard keys.
- **Stateless HMAC challenges, no lockout DoS:** Every WebAuthn challenge is HMAC-signed with a per-boot RAM key and bound to the exact action (`unlock` or `lock`). Nonces are recorded as spent only after cryptographic signature verification, so junk traffic cannot flood the store or lock out the human.
- **Honest limits:**
  - **No video feed:** PiKM has no HDMI capture; FileVault pre-boot typing is blind (requires single-user auto-focused prompt).
  - **Blind US-ASCII typing:** Only tap Unlock when your Mac is at the Lock Screen or FileVault prompt. USB HID cannot see which window has focus and types printable US ASCII (`0x20–0x7E`) assuming a US QWERTY input source.
  - **Agent pointer scope:** While your Mac is unlocked, a compromised agent holding `agent-token` can click anywhere on screen (including approving TCC dialogs or clicking an on-screen keyboard). Locking the Mac (`Ctrl+Cmd+Q`) keeps your desktop locked, though the pointer can still reach lock-screen controls.

---

## Real-World Gotchas & Recovery

- **512 MB RAM during `apt` upgrades:** On a 512 MB Pi Zero 2 W, heavy `apt` upgrades (like `udev` rebuilding `initramfs`) can hit OOM and freeze the board (and built-in Apple Silicon USB-C ports cannot software-power-cycle VBUS, so recovery takes a 2-second unplug/replug). Adding a temporary 1 GB swapfile before running `apt` or `install.sh` reduces OOM risk.
- **Renaming the Pi in Tailscale:** If you change the Pi's Tailscale hostname after setup, run `sudo tailscale serve reset` (note: this clears all Serve rules on the Pi), re-run the two `tailscale serve --bg` commands (`:443` and `:8443`), update `PIKM_ORIGIN` in `/etc/pikm/pikm.env` to the new `https://<new-hostname>.<tailnet>.ts.net` URL, and restart `pikm-web`. Because the WebAuthn RP ID derives from the hostname, renaming *after* passkey enrollment invalidates existing passkeys — run `pikm reset` and `pikm new-token` to re-enroll under the new hostname.

Follow steps 2–8 in [`AGENTS.md`](./AGENTS.md) directly over SSH for manual setup. To enroll another passkey, rotate the agent token, or wipe the vault:

```bash
sudo -u pikm /opt/pikm/.venv/bin/pikm new-token     # print a new enrollment token (then tap "Enroll Another Passkey" in UI)
sudo /opt/pikm/.venv/bin/pikm agent-token           # print a rotated agent token (update ~/.config/pikm/agent-token on Mac)
sudo -u pikm /opt/pikm/.venv/bin/pikm reset         # wipe vault.json; run new-token afterward to re-enroll
```

## License

MIT
