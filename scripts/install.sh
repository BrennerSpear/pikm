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
mkdir -p /etc/modules-load.d
printf '%s\n' dwc2 libcomposite > /etc/modules-load.d/pikm.conf

for account in pikm pikm-agent; do
    getent group "$account" >/dev/null || groupadd --system "$account"
    if ! id "$account" >/dev/null 2>&1; then
        useradd --system --gid "$account" --home-dir "/var/lib/$account" \
            --no-create-home --shell /usr/sbin/nologin "$account"
    fi
    if [[ $(id -Gn "$account") != "$account" ]]; then
        echo "Expected $account to belong only to its own group." >&2
        exit 1
    fi
done
install -d -m 0700 -o pikm -g pikm /var/lib/pikm
install -d -m 0755 -o pikm -g pikm /run/pikm
cat > /etc/udev/rules.d/99-pikm-hid.rules <<'RULE'
SUBSYSTEM=="hidg", KERNEL=="hidg0", GROUP="pikm", MODE="0660"
SUBSYSTEM=="hidg", KERNEL=="hidg1", GROUP="pikm-agent", MODE="0660"
RULE
udevadm control --reload-rules

install -d -m 0755 /usr/local/libexec/pikm /etc/pikm
mkdir -p /opt/pikm
if [[ ! -e /etc/pikm/pikm.env ]]; then
    install -m 0600 -o pikm -g pikm /dev/null /etc/pikm/pikm.env
    echo '# PIKM_ORIGIN=https://your-pi.example.com' > /etc/pikm/pikm.env
fi
chown pikm:pikm /etc/pikm/pikm.env
chmod 0600 /etc/pikm/pikm.env
python3 -m venv /opt/pikm/.venv
/opt/pikm/.venv/bin/python -m pip install --upgrade "$repo"
install -m 0755 "$repo/scripts/usb-gadget.sh" /usr/local/libexec/pikm/
install -m 0644 "$repo"/systemd/pikm-{gadget,web,agent}.service /etc/systemd/system/
systemctl daemon-reload

# Consumption and removal of plaintext tokens must survive a reinstall.
cli=/opt/pikm/.venv/bin/pikm
if [[ ! -e /var/lib/pikm/vault.json && ! -e /etc/pikm/.bootstrap-issued ]]; then
    runuser -u pikm -- "$cli" new-token --write-file /var/lib/pikm/bootstrap.token
    test -s /var/lib/pikm/vault.json
    test -s /var/lib/pikm/bootstrap.token
    [[ $(stat -c %a /var/lib/pikm/bootstrap.token) == 600 ]]
    touch /etc/pikm/.bootstrap-issued
fi
if [[ ! -e /etc/pikm/agent-token.sha256 ]]; then
    "$cli" agent-token --write-file /var/lib/pikm/agent.token
    test -s /var/lib/pikm/agent.token
    [[ $(stat -c %a /var/lib/pikm/agent.token) == 600 ]]
fi
test -s /etc/pikm/agent-token.sha256
chown root:pikm-agent /etc/pikm/agent-token.sha256
chmod 0640 /etc/pikm/agent-token.sha256
systemctl enable pikm-gadget.service pikm-web.service pikm-agent.service

cat <<'NEXT'
In your own SSH session, copy each newly issued token privately:
  sudo cat /var/lib/pikm/bootstrap.token
  sudo cat /var/lib/pikm/agent.token
Keep the bootstrap token for enrollment. Remove the agent plaintext from the Pi
after saving it securely on the Mac. Reinstalling preserves existing credentials.
Set PIKM_ORIGIN in /etc/pikm/pikm.env and reboot to activate the USB gadget.
NEXT
