#!/usr/bin/env bash
# Captures self-generated loopback traffic and checks the result. Needs sudo.
set -euo pipefail

denk=$1
iface=lo
[[ $(uname) == Darwin ]] && iface=lo0
dir=$(mktemp -d)
file=$dir/smoke.pcap
python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    s.sendto(b"denk-smoke", ("127.0.0.1", 47999))
    time.sleep(0.05)
' &
sender=$!
trap 'kill "$sender" 2>/dev/null || true; sudo rm -rf "$dir"' EXIT

sudo "$denk" capture -i "$iface" -f "udp port 47999" -w "$file" --count 5 --duration 30
out=$(sudo "$denk" connections "$file")
echo "$out"
grep -Eq "127\.0\.0\.1:47999 .* 5 +0 +50 +0$" <<<"$out"
