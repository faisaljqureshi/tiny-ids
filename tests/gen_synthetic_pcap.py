"""Synthetic PCAP traffic generator for Tiny-IDS (stdlib only).

Generates valid libpcap (.pcap) files containing Ethernet + IPv4 + TCP/UDP
headers (and minimal TLS ClientHello bytes where appropriate) for:
  1. normal_https.pcap     - Benign TLS 1.3 / HTTPS flows
  2. syn_port_scan.pcap    - Single-source rapid SYN port scan
  3. bot_swarm_probe.pcap  - Multi-source coordinated bot-swarm probing
  4. syn_flood.pcap        - Volumetric SYN burst flood
  5. c2_beacon.pcap        - Periodic encrypted C2-like beacon
  6. unseen_tunnel.pcap    - Held-out covert exfiltration/tunnel (for OOD check)
  7. mixed_demo.pcap       - Combined traffic stream for end-to-end demo
"""

from __future__ import annotations

import os
import random
import socket
import struct
from pathlib import Path

PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1)

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _ip_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)


def _eth_header(src_mac: bytes, dst_mac: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", 0x0800)


def _ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int) -> bytes:
    total_len = 20 + payload_len
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        random.randint(1, 65535),
        0x4000,
        64,
        proto,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )


def _tcp_header(sport: int, dport: int, flags: int, seq: int = 1000, ack: int = 0) -> bytes:
    return struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        (5 << 4),
        flags,
        64240,
        0,
        0,
    )


def _udp_header(sport: int, dport: int, payload_len: int) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + payload_len, 0)


def _tls_client_hello(sni: str = "example.com", num_ciphers: int = 12, num_exts: int = 10) -> bytes:
    """Build a minimal, valid-looking TLS ClientHello prefix for header-only parsing."""
    sni_bytes = sni.encode("ascii")
    sni_ext = struct.pack("!HHHBH", 0x0000, len(sni_bytes) + 5, len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    other_exts = b"".join(struct.pack("!HH", 0x000A + i, 0) for i in range(max(0, num_exts - 1)))
    exts = sni_ext + other_exts
    ciphers = b"".join(struct.pack("!H", 0x1301 + (i % 5)) for i in range(num_ciphers))
    body = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    rec = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    return rec


def make_tcp_packet(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int,
    wire_len: int,
    payload_prefix: bytes = b"",
) -> tuple[bytes, int]:
    """Construct Ethernet+IPv4+TCP packet truncated to 96 bytes, preserving orig_len."""
    src_mac = b"\x02\x00\x00\x00\x00\x01"
    dst_mac = b"\x02\x00\x00\x00\x00\x02"
    l4_len = max(20, wire_len - 34)
    ip = _ipv4_header(src_ip, dst_ip, 6, l4_len)
    tcp = _tcp_header(sport, dport, flags)
    raw = _eth_header(src_mac, dst_mac) + ip + tcp + payload_prefix
    cap = raw[:96]
    orig_len = max(len(raw), wire_len)
    return cap, orig_len


def make_udp_packet(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    wire_len: int,
) -> tuple[bytes, int]:
    src_mac = b"\x02\x00\x00\x00\x00\x01"
    dst_mac = b"\x02\x00\x00\x00\x00\x02"
    l4_len = max(8, wire_len - 34)
    ip = _ipv4_header(src_ip, dst_ip, 17, l4_len)
    udp = _udp_header(sport, dport, l4_len - 8)
    raw = (_eth_header(src_mac, dst_mac) + ip + udp)[:96]
    orig_len = max(len(raw), wire_len)
    return raw, orig_len


def write_pcap(path: Path, packets: list[tuple[float, bytes, int]]) -> None:
    packets_sorted = sorted(packets, key=lambda x: x[0])
    with path.open("wb") as f:
        f.write(PCAP_GLOBAL_HEADER)
        for ts, data, orig_len in packets_sorted:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), orig_len))
            f.write(data)


def gen_normal_https(rng: random.Random, start_ts: float = 1000.0, n_flows: int = 30) -> list[tuple[float, bytes, int]]:
    pkts: list[tuple[float, bytes, int]] = []
    hosts = [f"192.168.1.{10 + i}" for i in range(6)]
    servers = [f"104.16.{i}.{20 + i}" for i in range(1, 8)]
    snis = ["api.github.com", "cdn.cloudflare.com", "docs.python.org", "update.ubuntu.com"]

    for f_idx in range(n_flows):
        t = start_ts + f_idx * 0.35 + rng.uniform(0, 0.1)
        cli = rng.choice(hosts)
        srv = rng.choice(servers)
        sport = rng.randint(40000, 60000)
        dport = 443

        # 3-way handshake
        pkts.append((t, *make_tcp_packet(cli, srv, sport, dport, TCP_SYN, 74)))
        t += rng.uniform(0.012, 0.035)
        pkts.append((t, *make_tcp_packet(srv, cli, dport, sport, TCP_SYN | TCP_ACK, 74)))
        t += rng.uniform(0.002, 0.010)
        pkts.append((t, *make_tcp_packet(cli, srv, sport, dport, TCP_ACK, 66)))

        # TLS ClientHello
        t += rng.uniform(0.003, 0.012)
        ch = _tls_client_hello(rng.choice(snis), num_ciphers=14, num_exts=11)
        pkts.append((t, *make_tcp_packet(cli, srv, sport, dport, TCP_PSH | TCP_ACK, 517, ch)))

        # Bidirectional encrypted data
        for p in range(20):
            t += rng.uniform(0.005, 0.045)
            if p % 4 == 0:
                sz = rng.randint(120, 420)
                pkts.append((t, *make_tcp_packet(cli, srv, sport, dport, TCP_PSH | TCP_ACK, sz)))
            else:
                sz = rng.randint(900, 1460)
                pkts.append((t, *make_tcp_packet(srv, cli, dport, sport, TCP_PSH | TCP_ACK, sz)))
    return pkts


def gen_syn_port_scan(rng: random.Random, start_ts: float = 1020.0) -> list[tuple[float, bytes, int]]:
    pkts: list[tuple[float, bytes, int]] = []
    attacker = "185.220.101.42"
    target = "192.168.1.50"
    t = start_ts
    for port in range(20, 95):
        t += rng.uniform(0.002, 0.008)
        pkts.append((t, *make_tcp_packet(attacker, target, rng.randint(30000, 60000), port, TCP_SYN, 60)))
    return pkts


def gen_bot_swarm_probe(rng: random.Random, start_ts: float = 1030.0) -> list[tuple[float, bytes, int]]:
    pkts: list[tuple[float, bytes, int]] = []
    bots = [f"45.155.205.{10 + i}" for i in range(12)]
    target = "192.168.1.1"
    t = start_ts
    for step in range(90):
        t += rng.uniform(0.003, 0.015)
        bot = bots[step % len(bots)]
        dport = rng.choice([22, 23, 80, 443, 3389, 8080, 8443, 5900, 2323, 7547])
        pkts.append((t, *make_tcp_packet(bot, target, rng.randint(20000, 65000), dport, TCP_SYN, 60)))
    return pkts


def gen_syn_flood(rng: random.Random, start_ts: float = 1040.0) -> list[tuple[float, bytes, int]]:
    pkts: list[tuple[float, bytes, int]] = []
    attacker = "91.132.147.88"
    target = "192.168.1.10"
    t = start_ts
    for _ in range(180):
        t += rng.uniform(0.0005, 0.002)
        pkts.append((t, *make_tcp_packet(attacker, target, rng.randint(1024, 65535), 443, TCP_SYN, 60)))
    return pkts


def gen_c2_beacon(rng: random.Random, start_ts: float = 1050.0, n_flows: int = 8) -> list[tuple[float, bytes, int]]:
    pkts: list[tuple[float, bytes, int]] = []
    victim = "192.168.1.22"
    c2 = "198.51.100.77"
    for f_idx in range(n_flows):
        t = start_ts + f_idx * 1.2
        sport = 51000 + f_idx
        dport = 8443
        pkts.append((t, *make_tcp_packet(victim, c2, sport, dport, TCP_SYN, 66)))
        t += 0.02
        pkts.append((t, *make_tcp_packet(c2, victim, dport, sport, TCP_SYN | TCP_ACK, 66)))
        t += 0.005
        pkts.append((t, *make_tcp_packet(victim, c2, sport, dport, TCP_ACK, 60)))
        t += 0.01
        ch = _tls_client_hello("a9f8x7q.biz", num_ciphers=4, num_exts=3)
        pkts.append((t, *make_tcp_packet(victim, c2, sport, dport, TCP_PSH | TCP_ACK, 180, ch)))
        # Uniform periodic small heartbeats
        for _ in range(18):
            t += rng.uniform(0.18, 0.21)
            pkts.append((t, *make_tcp_packet(victim, c2, sport, dport, TCP_PSH | TCP_ACK, 118)))
            t += 0.025
            pkts.append((t, *make_tcp_packet(c2, victim, dport, sport, TCP_PSH | TCP_ACK, 104)))
    return pkts


def gen_unseen_tunnel(rng: random.Random, start_ts: float = 1070.0, n_flows: int = 6) -> list[tuple[float, bytes, int]]:
    """Covert DNS/UDP-style exfiltration tunnel (held-out unseen attack family)."""
    pkts: list[tuple[float, bytes, int]] = []
    victim = "192.168.1.33"
    exfil = "203.0.113.99"
    for f_idx in range(n_flows):
        t = start_ts + f_idx * 0.8
        sport = 55000 + f_idx
        for _ in range(24):
            t += rng.uniform(0.001, 0.004)
            # Heavy outbound uniform-ish chunks + tiny acks
            pkts.append((t, *make_udp_packet(victim, exfil, sport, 5353, rng.randint(1350, 1450))))
            t += 0.002
            pkts.append((t, *make_udp_packet(exfil, victim, 5353, sport, 68)))
    return pkts


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "data" / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)

    datasets = {
        "normal_https.pcap": gen_normal_https(rng),
        "syn_port_scan.pcap": gen_syn_port_scan(rng),
        "bot_swarm_probe.pcap": gen_bot_swarm_probe(rng),
        "syn_flood.pcap": gen_syn_flood(rng),
        "c2_beacon.pcap": gen_c2_beacon(rng),
        "unseen_tunnel.pcap": gen_unseen_tunnel(rng),
    }

    mixed: list[tuple[float, bytes, int]] = []
    for name, pkts in datasets.items():
        write_pcap(out_dir / name, pkts)
        mixed.extend(pkts)
        print(f"Generated {name:22s} ({len(pkts):4d} packets)")

    write_pcap(out_dir / "mixed_demo.pcap", mixed)
    print(f"Generated {'mixed_demo.pcap':22s} ({len(mixed):4d} packets)")


if __name__ == "__main__":
    main()
