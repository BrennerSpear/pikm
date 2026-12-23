# PiKM (Pi Keyboard & Mouse)

**Turn a Raspberry Pi Zero 2 W into a Passkey-gated USB keyboard and token-scoped USB mouse for your headless Mac.**

- **Human lane (`:443`):** Unlock your Mac's Lock Screen or FileVault pre-boot from your iPhone with **Face ID / Passkey PRF**. No decryption key ever touches the Pi's SD card.
- **Agent lane (`:8443`):** Let AI agents on your unlocked Mac trigger physical USB mouse clicks (`POST /click`) to approve macOS TCC (`Privacy & Security`) prompts that block synthetic input, with zero access to your password, keyboard, or unlock service.

![PiKM Architecture](docs/architecture.png)

| Assembled on Mac mini | Exploded View | Plugged-In Rear Cable |
| :---: | :---: | :---: |
| ![PiKM 3D-printed case assembled on Mac mini](docs/case-assembled.jpg) | ![PiKM 3D-printed case exploded view](docs/case-exploded.jpg) | ![PiKM 3D-printed case plugged-in rear cable](docs/case-rear.jpg) |

> **Optional 3D-printable case:** [Download the STL files (`pikm-case-stl.zip`)](./case/pikm-case-stl.zip) or see [`case/`](./case/) for print settings and assembly notes.

---

## How It Works

macOS blocks software input (`CGEventPost`, AppleScript, Accessibility) on the Lock Screen and TCC security prompts, and at FileVault pre-boot macOS hasn't booted yet. Those surfaces require a **physical USB HID device**.

Plugged into a Mac's USB-C port with one data cable, PiKM runs Linux USB gadget mode (`libcomposite`) exposing two separate hardware interfaces owned by **two OS-isolated daemons**:

| Daemon | Unix User | Tailscale Port | USB Device | Auth | Capability |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`pikm-web`** | `pikm` | `:443` | `/dev/hidg0` (Boot Keyboard) | WebAuthn Passkey (PRF required) | Unlock Mac + Lock Mac (`Ctrl+Cmd+Q`) |
| **`pikm-agent`** | `pikm-agent` | `:8443` | `/dev/hidg1` (Absolute Mouse `0–32767`) | Scoped Bearer Token (SHA-256 hashed) | `POST /click` at normalized `(x, y)` coordinates — no vault or keyboard access |

During a human unlock, `pikm-web` writes a short-lived one-way inhibit flag so `pikm-agent` yields (`423 Locked`) during the unlock window.

---

## Phone Interface

| First-Time Passkey Enrollment | Daily Face ID Unlock & Lock |
| :---: | :---: |
| ![PiKM Enrollment UI](docs/ui-enroll.png) | ![PiKM Unlock UI](docs/ui-unlock.png) |

---

## Hardware Needed

1. **[Raspberry Pi Zero 2 W (Board Only, no headers needed)](https://shop.pimoroni.com/en-us/products/raspberry-pi-zero-2-w?variant=39493046075475)**
   - *Stock note (as of Dec 22, 2026):* We link Pimoroni (an official UK reseller) because it was the only shop not sold out or marked up 3x+ on Amazon. International shipping and pre-paid duties apply to US orders (limit 1 per customer); check [raspberrypi.com](https://www.raspberrypi.com/products/raspberry-pi-zero-2-w/) or local Micro Center stock first if you want domestic shipping.
2. **Any microSD card (8 GB+)** — the Pi Zero 2 W does not include one (e.g. [SanDisk 32GB Ultra microSDHC (A1)](https://www.amazon.com/dp/B08GY9NYRM)). **No microSD card reader needed** — your coding agent flashes the card directly over USB through the Pi.
3. **One short (~8 in) data-capable micro-USB to USB-C cable** (e.g. [CableCreation Short Braided USB-C to Micro-USB, 0.65 ft / 480 Mbps](https://www.amazon.com/dp/B0744BKDRD)) — plug into the Pi's **`USB`** port (**inner** micro-USB port, *not* the outer `PWR` port, which has no data lines) and into a USB-C port on your Mac. One cable powers the Pi (~1 W) and carries both USB HID devices.

---

## Setup: Plug In & Paste to Your Agent

1. Leave the microSD card **out** of the Pi, and plug the Pi's **`USB`** (inner data) port into your unlocked Mac.
2. Paste this prompt into your coding agent (Claude Code, Codex, Antigravity, etc.):
   ```text
   Set up https://github.com/BrennerSpear/pikm on the Raspberry Pi Zero 2 W plugged into my Mac.
   ```

Your agent follows [`AGENTS.md`](./AGENTS.md) and walks you through everything end-to-end:

1. **Pre-flight checks:** Confirms you have [Tailscale](https://tailscale.com/) on your Mac and iPhone (free account, MagicDNS + HTTPS Certificates enabled), checks that macOS sees the Pi on USB, and reminds you to approve any macOS USB accessory prompt.
2. **Card-reader-free flashing (`rpiboot`):** Boots a tiny RAM Linux image onto the bare Pi over USB, asks you to slide the microSD card in, and flashes **Raspberry Pi OS Lite (64-bit)** with Wi-Fi and SSH pre-configured. *(If your Pi is already flashed and on Wi-Fi, it skips straight to install.)*
3. **Install & Tailscale HTTPS:** Configures the USB HID gadget, installs both OS-isolated `systemd` services (`pikm-web` on `:443`, `pikm-agent` on `:8443`), reboots once to activate `/dev/hidg0` and `/dev/hidg1` (pick **ANSI (US)** if macOS *Keyboard Setup Assistant* opens), and installs the scoped agent click token on your Mac.
4. **iPhone Face ID enrollment:** Hands you your private Tailscale URL (`https://<pi-name>.<tailnet>.ts.net`) to open with Tailscale active on your iPhone (iOS 18+ Safari) or another Mac (macOS 15+ Safari/Chrome). You copy the one-time enrollment token privately and enter it alongside your Mac login password directly on your phone — your agent sees neither — then tap **Enroll Passkey & Seal Password** (Face ID prompts twice to derive the PRF encryption key) and **Share → Add to Home Screen**. Apple Passkeys sync automatically across your PRF-compatible Apple devices via iCloud Keychain.
5. **Locking down the trust boundary:** Guides you to add an SSH key from another device (laptop or phone) for future maintenance and revoke the headless Mac's SSH access to the Pi so a compromised agent on the Mac can never touch `/dev/hidg0` or the vault.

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

It reports `POST :8443/state` (`locked` / `unlocked`) to `pikm-agent`, which publishes a read-only status file for `pikm-web`. Because the reporter runs on the Mac itself, treat this badge purely as UI convenience.

---

## Security Model & Honest Limits

- **No decryption key on disk (PRF-only):** Your browser derives a 256-bit AES-GCM key via HKDF-SHA256 from your Passkey's WebAuthn PRF output (`pikm-vault-v1`) and encrypts your password with your credential ID as authenticated data (AAD); the Pi stores only ciphertext, IV, salt, public key, and credential metadata in `/var/lib/pikm/vault.json` (`0600`). At unlock time, the Pi decrypts in RAM solely to emit USB keystrokes and never persists the key.
- **OS-enforced boundary between Human and Agent:** `pikm-web` (`uid=pikm`) has exclusive access to `/dev/hidg0` and `/var/lib/pikm`; `pikm-agent` (`uid=pikm-agent`) can only access `/dev/hidg1`, runs JSON-only (rejecting browser `Origin` headers), and never imports vault or WebAuthn code. Once you revoke setup-agent SSH access to the Pi (and optionally restrict Mac → Pi to `:8443` via Tailscale ACLs), a compromised agent on the Mac cannot unlock the Mac, read ciphertext, or press keyboard keys.
- **Stateless HMAC challenges, no lockout DoS:** Every WebAuthn challenge is HMAC-signed with a per-process RAM key and bound to the exact action (`unlock` or `lock`). Nonces are recorded as spent only after cryptographic signature verification, so junk traffic cannot flood the store or lock out the human.
- **Honest limits:**
  - **No video feed:** PiKM has no HDMI capture; FileVault pre-boot typing is blind (requires single-user auto-focused prompt).
  - **Blind US-ASCII typing:** Only tap Unlock when your Mac is at the Lock Screen or FileVault prompt. USB HID cannot see which window has focus and types printable US ASCII (`0x20–0x7E`) assuming a US QWERTY input source.
  - **Agent pointer scope:** While your Mac is unlocked, a compromised agent holding `agent-token` can click anywhere on screen (including approving TCC dialogs or clicking an on-screen keyboard). Locking the Mac (`Ctrl+Cmd+Q`) keeps your desktop locked, though the pointer can still reach lock-screen controls.

---

## Real-World Gotchas & Recovery

- **512 MB RAM during `apt` upgrades:** On a 512 MB Pi Zero 2 W, heavy `apt` upgrades (like `udev` rebuilding `initramfs`) can hit OOM and freeze the board (and built-in Apple Silicon USB-C ports cannot software-power-cycle VBUS, so recovery takes a 2-second unplug/replug). Adding a temporary 1 GB swapfile before running `apt` or `install.sh` reduces OOM risk.
- **Renaming the Pi in Tailscale:** If you change the Pi's Tailscale hostname after setup, run `sudo tailscale serve reset` (note: this clears all Serve rules on the Pi), re-run the two `tailscale serve --bg` commands (`:443` and `:8443`), update `PIKM_ORIGIN` in `/etc/pikm/pikm.env` to the new `https://<new-hostname>.<tailnet>.ts.net` URL, restart `pikm-web`, and re-run `install-mac-state-agent.sh` on the Mac if using the optional lock-state indicator. Because the WebAuthn RP ID derives from the hostname, renaming *after* passkey enrollment invalidates existing passkeys — run `/opt/pikm/.venv/bin/pikm reset` and `/opt/pikm/.venv/bin/pikm new-token` (as user `pikm`) to re-enroll under the new hostname.

### Manual Setup & Token Rotation

If your Pi is already flashed, follow steps 2–8 in [`AGENTS.md`](./AGENTS.md) manually (over SSH on the Pi, with step 5 on the Mac). To enroll another passkey, rotate the agent token, or wipe the vault (disable read-only `overlayfs` first if you enabled step 8):

```bash
sudo -u pikm /opt/pikm/.venv/bin/pikm new-token     # print a new enrollment token (then tap "Enroll Another Passkey" in UI)
sudo /opt/pikm/.venv/bin/pikm agent-token           # print a rotated agent token (update ~/.config/pikm/agent-token on Mac)
sudo -u pikm /opt/pikm/.venv/bin/pikm reset         # wipe vault.json; run new-token afterward to re-enroll
```

## License

MIT
