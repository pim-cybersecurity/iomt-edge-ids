#!/usr/bin/env bash
# Replay a CICIoMT2024 pcap into the gateway interface at a fixed rate (acceptance tests AT2/AT3)
# usage: sudo ./scripts/replay.sh <pcap> <iface> <pps>
tcpreplay --intf1="$2" --pps="$3" --stats=5 "$1"
