# AGENTS.md — Automated PiKM Setup Playbook

When a user pastes this repository URL into a coding agent (Claude Code, Codex, Antigravity, etc.) and asks you to set up **PiKM** on a Raspberry Pi Zero 2 W plugged into their Mac, follow this exact workflow.

## Hard Security Rules (Never Violate)

1. **NEVER ask the user for their Mac login password in chat, prompts, `.env` files, or CLI arguments.** The user enters their Mac password *only once* directly on their phone (or a trusted second Mac) over private Tailscale HTTPS during Passkey enrollment.
2. **NEVER read or print `/var/lib/pikm/bootstrap.token` into chat or agent transcripts.** Instruct the user to read it directly in their own SSH terminal (`sudo cat /var/lib/pikm/bootstrap.token`).
3. **Preserve OS isolation:** `pikm-web` (user `pikm`, `/dev/hidg0`, vault) and `pikm-agent` (user `pikm-agent`, `/dev/hidg1` only) MUST stay separate unprivileged services. Never add `pikm-agent` to the `pikm` group or grant it access to `/var/lib/pikm` or `/dev/hidg0`.
4. **NEVER expose PiKM to the public internet.** Serve both listeners strictly over Tailscale HTTPS (`tailscale serve`).

## Step-by-Step Agent Setup

### 0. Pre-Flight Checks
Before touching the Pi, verify prerequisites and guide the user through anything missing:
- **Tailscale:** Confirm Tailscale is installed and connected on **both** the headless Mac (`tailscale status`) and the user's iPhone (iOS 18+) or trusted second Mac (macOS 15+), with **MagicDNS** and **HTTPS Certificates** enabled on the tailnet.
- **2.4 GHz Wi-Fi:** Confirm the user has a **2.4 GHz** Wi-Fi network (Pi Zero 2 W does not support 5 GHz) and their 2-letter wireless country code (e.g., `US`).
- **Mac unlocked & cable check:** Confirm the Mac is **unlocked** (or *System Settings → Privacy & Security → Allow accessories to connect → Always*), and that they are using a **data-capable** micro-USB-to-USB-C cable plugged into the Pi's **`USB`** port (**inner** micro-USB port, **not** the outer `PWR` port, which carries power only).
  - If macOS *Keyboard Setup Assistant* opens on first plug, instruct the user to choose **ANSI (US)**. On Apple Silicon laptops, approve the accessory while unlocked.
- **SSH key on Mac:** Check `~/.ssh/id_ed25519.pub` (or generate one if none exists) so the Pi can be configured for key-based SSH during setup.

### 1. Flash & Boot the Pi (Default: No Card Reader via `rpiboot`)
Assume the user does **not** have a microSD card reader unless they tell you the Pi is already flashed and reachable over SSH.
- **If the Pi is already flashed with Raspberry Pi OS Lite (64-bit) + Wi-Fi + SSH:** Verify SSH reachability (`ssh <user>@<pi-host>`) and skip to Step 2.
- **Default bare-Pi `rpiboot` flow (no card reader required):**
  1. Ask the user to keep the microSD card **out** of the Pi and plug the bare Pi's inner `USB` port into the Mac.
  2. Verify the Pi enumerates on USB as **`BCM2710 Boot`** (`system_profiler SPUSBDataType | grep -i -C3 "BCM2710\|Broadcom"`). If it doesn't appear, check that they used the inner `USB` port and a data-capable cable.
  3. Ensure macOS build prerequisites (`xcode-select --install`, `brew install libusb pkg-config`) are present, then build and run [`rpiboot`](https://github.com/raspberrypi/usbboot#macos) with `mass-storage-gadget64` to boot a tiny RAM Linux image over USB. Ask the user to **slide the microSD card into the Pi while it stays plugged in**.
  4. Identify the newly attached USB block device (`diskutil list`) and **explicitly confirm the exact `/dev/diskN` target** before writing. Flash **Raspberry Pi OS Lite (64-bit, Bookworm or Trixie)** onto it, configure a login user, SSH key (`~/.ssh/id_ed25519.pub`), hostname, 2.4 GHz Wi-Fi (SSID/password + country code — pull from macOS only if authorized), eject cleanly, and ask the user to unplug/replug (or reboot) the Pi so it boots from the microSD card onto Wi-Fi.
  5. Wait ~45–60 seconds and verify SSH reachability (`ssh <user>@<pi-host>`).

### 2. Install Git & PiKM on the Pi
Pi OS Lite may not ship `git` by default. Note that a Pi Zero 2 W only has **512 MB RAM**: heavy `apt` upgrades (such as `udev` triggering `update-initramfs`) can OOM-freeze the board (built-in Apple Silicon USB-C ports cannot software-power-cycle VBUS, requiring a physical unplug/replug). Adding a temporary 1 GB swapfile before `apt` / `install.sh` reduces OOM risk.

Install `git`, clone (or update) this repo at `/opt/pikm`, and run the idempotent installer:

```bash
ssh <user>@<pi-host> '
  sudo apt-get update && sudo apt-get install -y git
  sudo mkdir -p /opt/pikm && sudo chown "$USER:$USER" /opt/pikm
  if [ -d /opt/pikm/.git ]; then
    git -C /opt/pikm pull --ff-only
  else
    git clone https://github.com/BrennerSpear/pikm.git /opt/pikm
  fi
  sudo /opt/pikm/scripts/install.sh
'
```

### 3. Enable Tailscale HTTPS for Both Isolated Listeners
1. If Tailscale is not installed on the Pi yet, install it (`curl -fsSL https://tailscale.com/install.sh | sh`) and run `sudo tailscale up` (give the user the Tailscale auth URL to click).
2. Publish the human Passkey UI on `:443` and the agent click API on `:8443`:
   ```bash
   sudo tailscale serve --bg --https=443 http://127.0.0.1:8787
   sudo tailscale serve --bg --https=8443 http://127.0.0.1:8788
   ```
3. Set **`PIKM_ORIGIN`** in `/etc/pikm/pikm.env` to the exact `https://<hostname>.<tailnet>.ts.net` URL shown by `tailscale serve status` (the WebAuthn RP ID derives automatically from its hostname):
   ```bash
   echo "PIKM_ORIGIN=https://<hostname>.<tailnet>.ts.net" | sudo tee /etc/pikm/pikm.env >/dev/null
   ```
   *(If the user renames the Pi's Tailscale hostname later, run `sudo tailscale serve reset` — which clears all Serve config on the Pi — re-run the two `tailscale serve` commands above, update `PIKM_ORIGIN` to match, run `sudo systemctl restart pikm-web`, and re-run `install-mac-state-agent.sh` on the Mac if using the optional lock-state reporter. Because the WebAuthn RP ID derives from the hostname, renaming after passkey enrollment requires re-enrolling via `sudo -u pikm /opt/pikm/.venv/bin/pikm reset` and `sudo -u pikm /opt/pikm/.venv/bin/pikm new-token --write-file /var/lib/pikm/bootstrap.token`.)*

### 4. Reboot Once to Activate USB HID Gadget
`dtoverlay=dwc2` requires one reboot on first setup:
```bash
sudo reboot
```
After ~20 seconds, reconnect and verify:
- `/dev/hidg0` belongs to group `pikm` (`0660`) and `/dev/hidg1` belongs to group `pikm-agent` (`0660`).
- `systemctl is-active pikm-gadget.service pikm-web.service pikm-agent.service` all return `active`.
- `curl -s http://127.0.0.1:8787/api/status` returns `"hid_ready": true`.
- `curl -s http://127.0.0.1:8788/health` returns `"hid_ready": true`.

### 5. Provision the Agent Token on the Mac
The agent bearer token authorizes **only** `pikm-agent` on `:8443` (`POST /click` and the optional `POST /state` lock-state badge — never unlock, keyboard, or vault access). Pipe it into a temporary file on the Mac without printing it to your transcript, verify it is non-empty, move it into place (so a reinstall or SSH failure never wipes an existing token), and then remove the plaintext copy from the Pi (leaving only its SHA-256 hash in `/etc/pikm/agent-token.sha256`):
```bash
mkdir -p ~/.config/pikm && chmod 700 ~/.config/pikm
tmp_tok=$(mktemp ~/.config/pikm/.agent-token.XXXXXX)
chmod 600 "$tmp_tok"
if ssh <user>@<pi-host> 'sudo test -s /var/lib/pikm/agent.token && sudo cat /var/lib/pikm/agent.token' > "$tmp_tok" && [ -s "$tmp_tok" ]; then
  mv "$tmp_tok" ~/.config/pikm/agent-token
  ssh <user>@<pi-host> 'sudo rm -f /var/lib/pikm/agent.token'
else
  rm -f "$tmp_tok"
  echo "Skipped: no new /var/lib/pikm/agent.token on Pi (existing local token preserved if present)."
fi
```

Test a harmless click on a **confirmed empty desktop corner** (e.g., `(0.02, 0.98)`) once unlocked:
```bash
curl -fsS -X POST "https://<hostname>.<tailnet>.ts.net:8443/click" \
  -H "Authorization: Bearer $(cat ~/.config/pikm/agent-token)" \
  -H "Content-Type: application/json" \
  -d '{"x": 0.02, "y": 0.98, "button": "left", "double": false}'
```
*(Coordinates `x, y` are normalized `[0.0, 1.0]` — divide screenshot pixel coordinates by screenshot width and height.)*

Optionally install the Mac lock-state LaunchAgent so the phone UI shows whether the Mac is currently locked or unlocked (from a local clone of this repo on the Mac, or after copying `mac/` from `/opt/pikm/mac` on the Pi):
```bash
./mac/install-mac-state-agent.sh "https://<hostname>.<tailnet>.ts.net:8443"
```

### 6. Hand Off Phone Passkey Enrollment to the User
Give the user `https://<hostname>.<tailnet>.ts.net` and these 3 steps (do **not** read `/var/lib/pikm/bootstrap.token` yourself):
1. In their own SSH terminal on the Pi, run `sudo cat /var/lib/pikm/bootstrap.token` to copy the one-time token.
2. With Tailscale active on their **iPhone** (Safari on iOS 18+) or **trusted second Mac** (macOS 15+ Safari/Chrome), open `https://<hostname>.<tailnet>.ts.net`, paste the token, type their Mac login password directly into the page, and tap **Enroll Passkey & Seal Password** (Face ID may prompt twice on iOS 18+ if the browser doesn't return the PRF output during registration).
3. On iPhone, tap **Share → Add to Home Screen** for fast access. *(Apple Passkeys sync automatically across PRF-compatible Apple devices on the same Apple Account with iCloud Keychain enabled — no separate enrollment needed per Apple device.)*

### 7. Revoke Setup-Agent SSH Access & Optionally Lock Down Tailscale ACLs
Once verified:
- Instruct the user to first add an SSH key from another device they own (laptop or phone SSH client) for future maintenance, then **remove the setup agent's SSH key** from the Pi's `~/.ssh/authorized_keys` — explain why: as long as the Mac can SSH into the Pi with `sudo`, a compromised process or agent on the Mac could write directly to `/dev/hidg0` or intercept the decrypted password in RAM during unlock, defeating the hardware security boundary.
- Optionally add a Tailscale ACL allowing `Mac → Pi:8443` (agent clicks + state badge only) and `Phone → Pi:443` (human Passkey unlock only), blocking `Mac → Pi:443`.

### 8. Optional: Read-Only SD Card (`overlayfs`)
After enrollment and testing succeed, the user can optionally enable read-only `overlayfs` so sudden power cuts cannot corrupt the SD card:
```bash
sudo raspi-config nonint do_overlayfs 0
```
Note: disable `overlayfs` before enrolling another passkey (`sudo -u pikm /opt/pikm/.venv/bin/pikm new-token --write-file /var/lib/pikm/bootstrap.token`), rotating the agent token (`sudo /opt/pikm/.venv/bin/pikm agent-token --write-file /var/lib/pikm/agent.token`), or wiping the vault (`sudo -u pikm /opt/pikm/.venv/bin/pikm reset`).
