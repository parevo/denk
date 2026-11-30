#!/usr/bin/env bash
# Records one AoE2 research scenario into the Git-ignored captures/ directory.
set -euo pipefail

usage="usage: $0 <macos|linux> <scenario> <run> <interface> [denk capture options]"
if (($# < 4)); then
    echo "$usage" >&2
    exit 2
fi
platform=$1 scenario=$2 run=$3 interface=$4
shift 4

root=$(cd "$(dirname "$0")/.." && pwd)
denk=${DENK:-$root/target/release/denk}
list=$root/games/aoe2/scenarios.txt

if [[ $platform != macos && $platform != linux ]]; then
    echo "$usage" >&2
    exit 2
fi
if ! grep -Fxq -- "$scenario" "$list"; then
    echo "unknown scenario '$scenario'; choose one from $list" >&2
    exit 2
fi
if [[ ! $run =~ ^[1-9][0-9]?$ ]]; then
    echo "run must be a number from 1 to 99" >&2
    exit 2
fi
if [[ ! -x $denk ]]; then
    echo "$denk not found; run: cargo build --release" >&2
    exit 1
fi

umask 077
dir=$root/captures/aoe2/$platform
mkdir -p "$dir"
file=$dir/$scenario-$run.pcap
if [[ -e $file ]]; then
    echo "$file already exists" >&2
    exit 1
fi
status=0
sudo "$denk" capture -i "$interface" -w "$file" "$@" || status=$?
if [[ -e $file ]]; then
    sudo chown "$(id -u):$(id -g)" "$file"
    "$denk" summary "$file"
fi
exit "$status"
