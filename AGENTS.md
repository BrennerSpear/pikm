# AGENTS.md — Automated PiKey Setup Playbook

When a user pastes this repository URL into a coding agent (Claude Code, Codex, Antigravity, etc.) and asks you to set up **PiKey** on a Raspberry Pi Zero 2 W plugged into their Mac, follow this exact workflow.

## Hard Security Rules (Never Violate)

1. **NEVER ask the user for their Mac login password in chat, prompts, `.env` files, or CLI arguments.** The user enters their Mac password *only once* directly on their phone/browser over private Tailscale HTTPS during Passkey enrollment.
2. **NEVER print `/var/lib/pikey/bootstrap.token` into chat or agent transcripts.** Tell the user to read it directly in their own SSH terminal (`sudo cat /var/lib/pikey/bootstrap.token`).
3. **NEVER run the PiKey web server as `root`.** Only the one-shot USB gadget setup (`pikey-gadget.service`) runs as root; `pikey.service` runs as the unprivileged `pikey` system user with write access only to `/dev/hidg0`, `/dev/hidg1`, and `/var/lib/pikey`.
4. **NEVER expose PiKey to the public internet.** Serve it strictly over Tailscale HTTPS (`tailscale serve`) or a private LAN reverse proxy with valid TLS (required for WebAuthn Passkeys).

## Step-by-Step Agent Setup

### 1. Confirm Hardware Connection
Ask the user to confirm:
- A **Raspberry Pi Zero 2 W** flashed with **Raspberry Pi OS Lite (64-bit, Bookworm or Trixie)** with SSH and Wi-Fi enabled via Raspberry Pi Imager.
- A **data-capable** micro-USB-to-USB-C cable plugged from the Pi's **`USB`** port (inner micro-USB port, **not** `PWR`) into a USB-C / Thunderbolt port on an **unlocked** Mac.
  - Note: If macOS *Keyboard Setup Assistant* opens on first plug, choose **ANSI (US)**. On Apple Silicon laptops, approve the accessory while unlocked (or allow accessories).
- Verify the Pi is reachable over SSH (e.g., `ssh pi@pikey.local` or Tailscale IP).

### 2. Install Git & PiKey on the Pi
Pi OS Lite may not ship `git` by default. Install `git`, clone (or update) this repo at `/opt/pikey`, and run the idempotent setup script:

```bash
ssh <user>@<pi-host> '
  sudo apt-get update && sudo apt-get install -y git
  sudo mkdir -p /opt/pikey && sudo chown "$USER:$USER" /opt/pikey
  if [ -d /opt/pikey/.git ]; then
    git -C /opt/pikey pull --ff-only
  else
    git clone https://github.com/BrennerSpear/pikey.git /opt/pikey
  fi
  sudo /opt/pikey/scripts/setup-pi.sh
'
```

### 3. Enable Tailscale HTTPS (Required for WebAuthn Passkeys)
WebAuthn Passkeys require a valid HTTPS origin (`https://<pi-name>.<tailnet>.ts.net`):
1. If Tailscale is not installed on the Pi yet, install it (`curl -fsSL https://tailscale.com/install.sh | sh`) and run `sudo tailscale up` (give the user the Tailscale auth URL to click).
2. Expose the local loopback server (`127.0.0.1:8787`) over Tailscale HTTPS:
   ```bash
   sudo tailscale serve --bg http://127.0.0.1:8787
   ```
3. Set **`PIKEY_ORIGIN`** in `/etc/pikey/pikey.env` to the exact `https://<hostname>.<tailnet>.ts.net` URL shown by `tailscale serve status`. **Omit `PIKEY_RP_ID`** so it derives automatically as the bare hostname (setting `PIKEY_RP_ID` to an `https://` URL will fail startup):
   ```bash
   echo "PIKEY_ORIGIN=https://<hostname>.<tailnet>.ts.net" | sudo tee /etc/pikey/pikey.env >/dev/null
   ```

### 4. Reboot Once to Activate USB HID Gadget
`dtoverlay=dwc2` requires one reboot on first setup (do **not** restart `pikey.service` before rebooting, because `/sys/class/udc` is not active yet):
```bash
sudo reboot
```
After ~20 seconds, reconnect and verify:
- `/dev/hidg0` (keyboard) and `/dev/hidg1` (mouse) exist and belong to group `pikey` (`0660`).
- `systemctl is-active pikey-gadget.service pikey.service` both return `active`.
- `curl -s http://127.0.0.1:8787/api/status` returns `"hid_ready": true`.

### 5. Hand Off Phone Passkey Enrollment to the User
Give the user the Tailscale HTTPS URL and these 3 steps (do **not** read `/var/lib/pikey/bootstrap.token` yourself):
1. In their own SSH terminal on the Pi, run `sudo cat /var/lib/pikey/bootstrap.token` to copy the one-time token.
2. With Tailscale active on their **iPhone** (Safari) or **Mac**, open `https://<hostname>.<tailnet>.ts.net`, paste the token, type their Mac login password directly into the page, and tap **Enroll Passkey & Save** (Face ID prompts twice on iOS 18+ to derive the PRF encryption key).
3. On iPhone, tap **Share → Add to Home Screen** for fast access.

### 6. Revoke Setup-Agent SSH Access (Important for Hardware Isolation)
Once the user confirms unlock works:
- Instruct the user to **remove the setup agent's SSH key** from the Pi's `~/.ssh/authorized_keys` (and optionally block Mac → Pi traffic via Tailscale ACLs). Hardware isolation only holds once agents running on the Mac no longer have SSH access to the Pi.

### 7. Optional: Read-Only SD Card (`overlayfs`)
Only *after* enrollment and testing succeed, the user can optionally enable Raspberry Pi OS read-only `overlayfs` so sudden power cuts cannot corrupt the SD card:
```bash
sudo raspi-config nonint do_overlayfs 0
```
Note: `overlayfs` discards writes across reboots, so disable it first if you later enroll another passkey, rotate the password, or issue a new token (`sudo -u pikey /opt/pikey/.venv/bin/python -m pikey.vault new-token`).

## Verification Checklist
- [ ] `GET /api/status` reports `"configured": true`, `"hid_ready": true`.
- [ ] Lock the Mac (`Ctrl+Cmd+Q`), tap **Unlock Mac with Face ID / Passkey** on phone, and confirm the Mac unlocks cleanly.
- [ ] Confirm `/var/lib/pikey/bootstrap.token` was automatically deleted after enrollment.
- [ ] Confirm setup-agent SSH access to the Pi is revoked.
