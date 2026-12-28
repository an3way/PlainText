#!/bin/bash
# Records the demo on the client machine. The coffee shop must be open on the server.
# Run it only inside the isolated virtual network:
#
#     sudo bash record.sh
set -euo pipefail

CLIENT=10.0.0.1
SERVER=10.0.0.2
SITE=mugglow.test
FILE=/tmp/demo-final.pcap

# Stop on any other machine, so nothing outside the lab is ever scanned.
if ! ip -br addr show eth0 | grep -qF " $CLIENT/24"; then
  echo "This is not the lab client ($CLIENT). Nothing was done."
  exit 1
fi

visit() { curl -sS --fail --noproxy '*' --max-time 5 --resolve "$SITE:80:$SERVER" -o /dev/null "$@"; }
if ! visit "http://$SITE/"; then
  echo "The coffee shop does not answer. Start coffee.py on the server first."
  exit 1
fi

rm -f "$FILE"
tcpdump -i eth0 -U -w "$FILE" &
RECORDER=$!
trap 'kill -INT $RECORDER 2>/dev/null || true' EXIT
sleep 3

echo "1. Open the coffee shop and sign in"
visit "http://$SITE/"
sleep 4
visit --data 'username=demo.user&password=not-a-real-password' "http://$SITE/login"
sleep 5

echo "2. Scan ports 1 to 100"
nmap -n -Pn -p 1-100 "$SERVER" > /dev/null
sleep 5

echo "3. Look up 15 random names"
for _ in $(seq 15); do
  # There is no DNS server, so dig always reports an error. Only the questions matter.
  dig +tries=1 +time=1 "@$SERVER" "$(openssl rand -hex 14).updates.test" > /dev/null || true
  sleep 0.3
done
sleep 2

kill -INT $RECORDER
wait $RECORDER || true
trap - EXIT
echo "Done: $FILE"
