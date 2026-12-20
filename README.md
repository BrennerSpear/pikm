# PiKey

**Turn a $15 Raspberry Pi Zero 2 W into a Passkey-gated USB hardware keyboard that unlocks your headless Mac with Face ID.**

No $100 IP-KVM. No opening Screen Sharing. No storing your Mac password where AI agents can read it.

---

## Why a $15 Pi instead of a $100 KVM?

macOS blocks software input (`CGEventPost`, AppleScript, Accessibility) on the Lock Screen and security prompts, and at the FileVault pre-boot screen macOS hasn't booted yet. Those screens require a physical USB HID device.

Plugged into a USB-C port, a Pi Zero 2 W uses Linux USB gadget mode (`libcomposite`) to enumerate as a standard USB keyboard (with a 1-pixel mouse nudge to wake sleeping displays):

- **Unlocks `loginwindow`** so GUI and Accessibility agents can get back to work.
- **Types into FileVault pre-boot (blind)** after a reboot, provided your Mac boots straight to a focused password field (and has *Start up automatically after a power failure* enabled for outages).
- **Sends hardware keys (`Enter`, `Space`, `Esc`, `Tab`, `Left`, `Right`, `Ctrl+Cmd+Q`)** for focused prompts and instant remote lock.
- **Keeps your password off the Mac** — the Pi sits outside macOS over one-way USB HID.

**When you still want a $100 IP-KVM:** PiKey has no HDMI capture or cursor control. If your Mac fails to boot, drops off the network, needs multi-user FileVault selection, or hits a TCC prompt that requires a mouse click, get a full IP-KVM (JetKVM, NanoKVM, PiKVM). If your Mac is healthy and you just need a Face ID button to clear the Lock Screen for Screen Sharing or your agents, a $15 Pi on one cable covers daily use.

---

## Hardware Needed (~$15–$20)

1. **Raspberry Pi Zero 2 W** (~$15) + any microSD card (8 GB+)
2. **One short data-capable micro-USB to USB-C cable** — plug into the Pi's **`USB`** port (inner port, *not* `PWR`) and into a USB-C port on your Mac. One cable powers the Pi (~1 W) and carries USB HID data.

> **First-plug macOS check:** Plug the Pi in while your Mac is **unlocked** (or set *System Settings → Privacy & Security → Allow accessories to connect → Always*). If *Keyboard Setup Assistant* opens, choose **ANSI (US)** — PiKey types printable US ASCII using a US QWERTY keymap.

---

## Fastest Setup: Paste This Repo to Your Agent

1. Flash **Raspberry Pi OS Lite (64-bit)** onto the microSD card with [Raspberry Pi Imager](https://www.raspberrypi.com/software/) (enable SSH + Wi-Fi in the imager settings).
2. Plug the Pi's **`USB`** (inner data) port into your unlocked Mac.
3. Paste this prompt into your coding agent (Claude Code, Codex, Antigravity, etc.):
   > *"Set up `https://github.com/BrennerSpear/pikey` on my Raspberry Pi Zero 2 W at `<user>@<pi-host>`."*

Your agent will follow [`AGENTS.md`](./AGENTS.md) to configure the USB HID gadget, install the `systemd` services, enable Tailscale HTTPS, and hand you the private enrollment URL — **without ever asking for your Mac password or bootstrap token in chat**.

---

## Phone Setup (iPhone Face ID Unlock)

1. In your own SSH terminal on the Pi, copy the one-time enrollment token:
   ```bash
   sudo cat /var/lib/pikey/bootstrap.token
   ```
2. With **Tailscale** active on your iPhone, open `https://<pi-name>.<tailnet>.ts.net` in **Safari**.
3. Paste the one-time bootstrap token, type your Mac login password directly into the page, and tap **Enroll Passkey & Save** (Face ID prompts twice on iOS 18+: once to create the passkey, once to derive the encryption key).
4. Tap **Share → Add to Home Screen** on iPhone.

From then on, whenever your Mac is locked or an agent pings you for an unlock:
1. Tap the **PiKey** icon on your Home Screen.
2. Tap **Unlock Mac with Face ID / Passkey**.
3. Done — PiKey wakes the display, waits briefly, types your password over USB HID, and presses Return.

---

## Security Model

- **One-way USB + Passkey gate:** USB HID runs one-way from the Pi into the Mac, and every unlock or key press requires a live WebAuthn Passkey assertion. Once you revoke setup-agent SSH access to the Pi, even a compromised agent on the same tailnet cannot read your password or trigger keystrokes (and you can block Mac → Pi traffic altogether with Tailscale ACLs).
- **No decryption key on disk (WebAuthn PRF):** On browsers supporting WebAuthn PRF (iOS 18+ / macOS Safari & Chrome), your browser encrypts your password client-side with AES-256-GCM using a 32-byte key derived from your Passkey. The Pi stores only ciphertext at rest and holds the PRF key in memory solely while typing. Browsers without PRF ask before falling back to a local AES-256-GCM vault gated by verified Passkey assertions.
- **Locked-down service defaults:** Unprivileged `pikey` user (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `LimitCORE=0`, `IPAddressAllow=localhost`), strict `Origin` / RP ID checks, purpose-bound single-use 120-second challenges, atomic sign-count rollback checks, 5-attempt lockout, single-use bootstrap token deleted on enrollment, and guaranteed all-zero HID key release on error.
- **Optional read-only SD card:** After enrollment, run `sudo raspi-config nonint do_overlayfs 0` so sudden power cuts cannot corrupt the card (disable `overlayfs` first if you later enroll another passkey or rotate the password).

---

## Manual Setup (Without an Agent)

```bash
# On the Raspberry Pi Zero 2 W:
sudo apt-get update && sudo apt-get install -y git
sudo mkdir -p /opt/pikey && sudo chown "$USER:$USER" /opt/pikey
git clone https://github.com/BrennerSpear/pikey.git /opt/pikey
sudo /opt/pikey/scripts/setup-pi.sh

# Expose privately over Tailscale HTTPS (required for WebAuthn Passkeys):
sudo tailscale serve --bg http://127.0.0.1:8787

# Set your Tailscale HTTPS origin (RP ID derives automatically), then reboot once:
echo "PIKEY_ORIGIN=https://<pi-name>.<tailnet>.ts.net" | sudo tee /etc/pikey/pikey.env >/dev/null
sudo reboot

# After reboot, copy the one-time enrollment token for your phone:
sudo cat /var/lib/pikey/bootstrap.token
```

## License

MIT
