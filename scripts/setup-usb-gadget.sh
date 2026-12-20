#!/bin/bash
set -euo pipefail

die() { echo "PiKey: $*" >&2; exit 1; }
(( EUID == 0 )) || die "run as root"
[[ $# == 0 || ( $# == 1 && ${1:-} == --teardown ) ]] || die "usage: $0 [--teardown]"

g=/sys/kernel/config/usb_gadget/pikey
c=$g/configs/c.1

teardown() {
    [[ -d $g ]] || return 0
    if [[ -n $(cat "$g/UDC") ]]; then
        printf '\n' > "$g/UDC"
    fi
    for f in hid.usb1 hid.usb0; do
        if [[ -L $c/$f ]]; then unlink "$c/$f"; fi
        if [[ -d $g/functions/$f ]]; then rmdir "$g/functions/$f"; fi
    done
    for dir in "$c/strings/0x409" "$c" "$g/strings/0x409" "$g"; do
        if [[ -d $dir ]]; then rmdir "$dir"; fi
    done
}

modprobe libcomposite
mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
teardown
if [[ ${1:-} == --teardown ]]; then exit 0; fi

shopt -s nullglob
for ((i=0; i<100; i++)); do
    controllers=(/sys/class/udc/*)
    if (( ${#controllers[@]} )); then break; fi
    sleep 0.1
done
(( ${#controllers[@]} )) || die "no UDC found. Enable dwc2 and reboot."
udevadm settle --timeout=10
[[ ! -e /dev/hidg0 && ! -e /dev/hidg1 ]] || die "HID device numbers already in use"

trap teardown EXIT
mkdir "$g"
echo 0x1d6b > "$g/idVendor"
echo 0x0104 > "$g/idProduct"
echo 0x0200 > "$g/bcdUSB"
mkdir "$g/strings/0x409"
echo PiKey > "$g/strings/0x409/manufacturer"
echo 'PiKey USB HID' > "$g/strings/0x409/product"
echo 00000001 > "$g/strings/0x409/serialnumber"
mkdir "$c" "$c/strings/0x409"
echo 'Keyboard and mouse' > "$c/strings/0x409/configuration"
echo 250 > "$c/MaxPower"

# Emit each binary descriptor in a single configfs write.
hid_function() {
    local f=$g/functions/$1
    mkdir "$f"
    echo 1 > "$f/subclass"
    echo "$2" > "$f/protocol"
    echo "$3" > "$f/report_length"
    python3 -c 'import os,sys; os.write(1,bytes.fromhex(sys.stdin.read()))' > "$f/report_desc"
    ln -s "$f" "$c/$1"
}

# Boot keyboard: modifiers, reserved byte, LED output, six key usages.
hid_function hid.usb0 1 8 <<'HEX'
05 01 09 06 a1 01 05 07 19 e0 29 e7 15 00 25 01
75 01 95 08 81 02 95 01 75 08 81 01 95 05 75 01
05 08 19 01 29 05 91 02 95 01 75 03 91 01 95 06
75 08 15 00 25 65 05 07 19 00 29 65 81 00 c0
HEX

# Mouse: three buttons, five padding bits, signed relative X, Y and wheel.
hid_function hid.usb1 2 4 <<'HEX'
05 01 09 02 a1 01 09 01 a1 00 05 09 19 01 29 03
15 00 25 01 95 03 75 01 81 02 95 01 75 05 81 01
05 01 09 30 09 31 09 38 15 81 25 7f 75 08 95 03
81 06 c0 c0
HEX

echo "${controllers[0]##*/}" > "$g/UDC"
udevadm settle --timeout=10
for node in /dev/hidg0 /dev/hidg1; do
    [[ -c $node ]] || die "missing $node"
    chgrp pikey "$node"
    chmod 0660 "$node"
done
trap - EXIT
