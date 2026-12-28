#!/bin/bash
# Joins the lab network like a new device: asks for an address with an invented name,
# then announces itself. Run it on the server machine while the client records:
#
#     sudo bash names.sh
set -euo pipefail

HERE=$(dirname "$(readlink -f "$0")")
OTHER=10.0.0.1
NAME=demo-phone

# Stop on any other machine. Only the lab server has this saved connection and address.
if ! nmcli -g ipv4.addresses con show lab 2> /dev/null | grep -qxF '10.0.0.2/24'; then
  echo "This is not the lab server. Nothing was done."
  exit 1
fi

finish() {
  nmcli con up lab > /dev/null # back to the fixed address
  nmcli con delete lab-dhcp > /dev/null 2>&1 || true
}
trap finish EXIT

nmcli con delete lab-dhcp > /dev/null 2>&1 || true
nmcli con add type ethernet ifname eth0 con-name lab-dhcp autoconnect no \
  ipv4.method auto ipv4.dhcp-hostname "$NAME" ipv6.method disabled > /dev/null
echo "1. Ask for an address as $NAME"
nmcli con up lab-dhcp > /dev/null
OWN=$(ip -4 -o addr show eth0 | awk '{ sub("/.*", "", $4); print $4; exit }')
echo "   Got $OWN"

echo "2. Announce"
python3 "$HERE/names.py" "$OWN" "$OTHER"
ping -c 2 "$OTHER" > /dev/null || true
echo "Done. Stop the recording on the client now."
