#!/bin/bash
set -euo pipefail

(( EUID == 0 )) || { echo "Run with sudo." >&2; exit 1; }
repo=$(cd "$(dirname "$0")/.." && pwd)
boot=/boot/firmware/config.txt
[[ -f $boot ]] || boot=/boot/config.txt
[[ -f $boot ]] || { echo "Missing Raspberry Pi boot configuration." >&2; exit 1; }

apt-get update
apt-get install -y python3-venv python3-pip kmod udev
# Pi OS may already have a host-only dwc2 overlay in a [cm5] section.
if ! awk '
    BEGIN { global = 1 }
    /^[[:space:]]*\[/ { global = ($0 ~ /^[[:space:]]*\[all\]/) }
    global && /^[[:space:]]*dtoverlay=dwc2([,#[:space:]]|$)/ && !/dr_mode=host/ { found = 1 }
    END { exit !found }
' "$boot"; then
    printf '\n[all]\ndtoverlay=dwc2\n' >> "$boot"
fi
touch /etc/modules
for module in dwc2 libcomposite; do
    if ! grep -Eq "^[[:space:]]*$module([[:space:]]|$)" /etc/modules; then
        printf '\n%s\n' "$module" >> /etc/modules
    fi
done

getent group pikey >/dev/null || groupadd --system pikey
if ! id pikey >/dev/null 2>&1; then
    useradd --system --gid pikey --home-dir /var/lib/pikey --shell /usr/sbin/nologin pikey
fi
install -d -m 0700 -o pikey -g pikey /var/lib/pikey
cat > /etc/udev/rules.d/99-pikey-hid.rules <<'RULE'
SUBSYSTEM=="hidg", KERNEL=="hidg[01]", GROUP="pikey", MODE="0660"
RULE
udevadm control --reload-rules

install -d -m 0755 /usr/local/libexec/pikey /etc/pikey
if [[ ! -e /etc/pikey/pikey.env ]]; then
    install -m 0600 /dev/null /etc/pikey/pikey.env
    cat > /etc/pikey/pikey.env <<'ENV'
# PIKEY_ORIGIN=https://your-pi.example.com
# PIKEY_RP_ID=your-pi.example.com
ENV
fi
python3 -m venv /opt/pikey/.venv
/opt/pikey/.venv/bin/python -m pip install --upgrade "$repo"
install -m 0755 "$repo/scripts/setup-usb-gadget.sh" /usr/local/libexec/pikey/
install -m 0644 "$repo/systemd/pikey-gadget.service" "$repo/systemd/pikey.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable pikey-gadget.service pikey.service

# Keep a separate installation marker so consuming the token cannot re-enable enrollment.
if [[ ! -e /etc/pikey/.bootstrap-issued ]]; then
    runuser -u pikey -- python3 -I - <<'PY'
import os
import secrets
from pathlib import Path

os.umask(0o077)
path = Path("/var/lib/pikey/bootstrap.token")
if not path.exists():
    token = secrets.token_urlsafe(32)
    with path.open("x") as f:
        f.write(token + "\n")
    print("Created one-time enrollment token at /var/lib/pikey/bootstrap.token (0600).")
    print("Retrieve it directly in your own SSH session: sudo cat /var/lib/pikey/bootstrap.token")
PY
    touch /etc/pikey/.bootstrap-issued
fi

cat <<'NEXT'
With Tailscale installed and connected, run:
  sudo tailscale serve --bg http://127.0.0.1:8787
Set PIKEY_ORIGIN to the HTTPS origin in /etc/pikey/pikey.env (PIKEY_RP_ID derives
automatically from the hostname), then run:
  sudo reboot

Optional, only after enrollment and testing:
  sudo raspi-config nonint do_overlayfs 0
OverlayFS discards subsequent writes on reboot (disable it before re-enrolling
or changing passwords).
NEXT
