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

# The research script must leave a file its caller can read, and refuse reuse.
root=$(cd "$(dirname "$0")/.." && pwd)
script=$root/scripts/capture-scenario.sh
platform=linux
[[ $(uname) == Darwin ]] && platform=macos
recorded=$root/captures/aoe2/$platform/idle-99.pcap
if [[ -e $recorded ]]; then
    echo "$recorded exists; move it before running this check" >&2
    exit 1
fi
trap 'kill "$sender" 2>/dev/null || true; sudo rm -rf "$dir"; rm -f "$recorded"' EXIT
record() { DENK=$(cd "$(dirname "$denk")" && pwd)/denk "$script" "$platform" idle 99 "$iface" -f "udp port 47999" --count 5 --duration 30; }
record | grep -Eq "^Packets +5$"
if record; then
    echo "existing recording was not refused" >&2
    exit 1
fi
