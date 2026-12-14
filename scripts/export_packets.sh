#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TSHARK=${TSHARK:-/Applications/Wireshark.app/Contents/MacOS/tshark}
mkdir -p data
shopt -s nullglob
files=(captures/*.pcapng)
if (( ${#files[@]} == 0 )); then echo 'No local PCAPNG files found.' >&2; exit 1; fi
for capture in "${files[@]}"; do
  "$TSHARK" -n -r "$capture" -Y 'ip.addr == 192.168.64.1 && ip.addr == 192.168.64.2 && tcp && tcp.port != 22' -T fields -E header=y -E separator=, -E quote=d -E occurrence=f \
    -e frame.number -e frame.time_epoch -e ip.src -e ip.dst -e frame.len -e frame.protocols -e tcp.stream -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.reset -e tcp.flags.fin -e tcp.analysis.retransmission -e tcp.len -e http.request.method -e http.response.code > "data/$(basename "$capture" .pcapng).csv"
done
