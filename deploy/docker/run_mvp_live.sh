#!/bin/sh
set -eu

PCAP="${1:-data/samples/mixed_demo.pcap}"

# Create isolated virtual Ethernet pair for live-capture MVP
ip link add veth0 type veth peer name veth1
ip link set veth0 up
ip link set veth1 up

echo "Starting live tinyids capture on veth0 (128MB RAM cap)..."
./tinyids --iface veth0 &
IDS_PID=$!
sleep 1

echo "Replaying $PCAP onto veth1 at 10 Mbps..."
tcpreplay --intf1=veth1 --mbps=10 "$PCAP"

sleep 1
kill -TERM "$IDS_PID" 2>/dev/null || true
wait "$IDS_PID" 2>/dev/null || true
