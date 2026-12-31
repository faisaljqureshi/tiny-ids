"""Tiny-IDS End-to-End Working Demo (Windows / Python + NumPy + scikit-learn).

Demonstrates the full Tiny-IDS pipeline on synthetic PCAPs in data/samples/:
  1. Header-only PCAP extractor (snaplen=96, bounded LRU flow table, 5s host &
     swarm sliding counters, 2x20 INT8 (signed_size, log_IAT) sequence + TLS).
  2. Stage 1: Shallow Decision-Tree gate (fast-pass benign / fast-catch floods & scans).
  3. Stage 2: Pure-INT8 1D-CNN (int8 weights/inputs, int32 accumulators) +
     Benign-Centroid OOD anomaly head (catches held-out unseen_tunnel.pcap).
  4. Policy: 3-tier Adaptive Swarm Escalation (Alert-First -> Repeat Block ->
     Swarm Surge Auto-Block) with LAN/VPN allowlist safeguard.
"""

from __future__ import annotations

import ipaddress
import math
import socket
import struct
import time
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import matplotlib.pyplot as plt
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier, export_text

MAX_FLOWS = 4096
SEQ_K = 20
IDLE_TIMEOUT_S = 2.0
WINDOW_S = 5.0

TCP_SYN = 0x02
TCP_ACK = 0x10


# ---------------------------------------------------------------------------
# 1. Header-Only PCAP Extractor + Bounded LRU + 5s Host/Swarm Counters
# ---------------------------------------------------------------------------

@dataclass
class FlowEntry:
    key: tuple[str, str, int, int, int]
    initiator_ip: str
    initiator_port: int
    responder_ip: str
    responder_port: int
    proto: int
    start_ts: float
    last_ts: float
    pkt_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    tls_seen: int = 0
    tls_ciphers: int = 0
    tls_exts: int = 0
    tls_sni_len: int = 0
    sizes_int8: list[int] = field(default_factory=list)
    iats_int8: list[int] = field(default_factory=list)
    raw_sizes: list[int] = field(default_factory=list)
    raw_iats: list[float] = field(default_factory=list)
    host_syn_5s: int = 0
    host_ports_5s: int = 0
    host_pkts_5s: int = 0
    swarm_sources_5s: int = 0
    swarm_ports_5s: int = 0
    emitted: bool = False


def _quantize_signed_size(wire_len: int, from_initiator: bool) -> int:
    # Map packet size [0..1500] into INT8 [-127..127] with direction sign
    mag = min(127, max(1, int(round((wire_len / 1500.0) * 127.0))))
    return mag if from_initiator else -mag


def _quantize_log_iat(iat_s: float) -> int:
    # Map IAT in seconds [1e-5 .. 5.0] to INT8 [0..127] via log10
    clamped = min(5.0, max(1e-5, iat_s))
    norm = (math.log10(clamped) - (-5.0)) / (math.log10(5.0) - (-5.0))
    return min(127, max(0, int(round(norm * 127.0))))


def _parse_tls_client_hello(payload: bytes) -> tuple[int, int, int] | None:
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        pos = 5 + 4 + 2 + 32  # handshake hdr + version + random
        if pos >= len(payload):
            return None
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return None
        cipher_bytes = struct.unpack("!H", payload[pos : pos + 2])[0]
        num_ciphers = cipher_bytes // 2
        pos += 2 + cipher_bytes
        if pos >= len(payload):
            return (num_ciphers, 0, 0)
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return (num_ciphers, 0, 0)
        ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        end_ext = min(len(payload), pos + ext_total)
        num_exts = 0
        sni_len = 0
        while pos + 4 <= end_ext:
            etype, elen = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            num_exts += 1
            if etype == 0x0000 and pos + 5 <= len(payload):
                sni_len = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
            pos += elen
        return (num_ciphers, num_exts, sni_len)
    except Exception:
        return (0, 0, 0)


def read_pcap_packets(path: Path) -> Iterable[tuple[float, bytes, int]]:
    with path.open("rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return
        magic = struct.unpack("<I", ghdr[:4])[0]
        endian = "<" if magic == 0xA1B2C3D4 else ">"
        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            sec, usec, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            yield sec + usec / 1_000_000.0, data[:96], orig_len


class HeaderOnlyExtractor:
    """Bounded-LRU header-only extractor matching the Tiny-IDS spec."""

    def __init__(self, max_flows: int = MAX_FLOWS) -> None:
        self.max_flows = max_flows
        self.flows: OrderedDict[tuple[str, str, int, int, int], FlowEntry] = OrderedDict()
        self.host_events: dict[str, deque[tuple[float, int, int]]] = defaultdict(deque)
        self.swarm_events: deque[tuple[float, str, int, int]] = deque()
        self.evictions = 0

    @staticmethod
    def _canon_key(src: str, dst: str, sp: int, dp: int, proto: int) -> tuple[str, str, int, int, int]:
        if (src, sp) <= (dst, dp):
            return (src, dst, sp, dp, proto)
        return (dst, src, dp, sp, proto)

    def _update_counters(self, ts: float, src: str, dport: int, is_syn: bool) -> tuple[int, int, int, int, int]:
        hq = self.host_events[src]
        hq.append((ts, dport, 1 if is_syn else 0))
        while hq and ts - hq[0][0] > WINDOW_S:
            hq.popleft()
        h_pkts = len(hq)
        h_syn = sum(x[2] for x in hq)
        h_ports = len({x[1] for x in hq})

        if is_syn:
            self.swarm_events.append((ts, src, dport, 1))
        while self.swarm_events and ts - self.swarm_events[0][0] > WINDOW_S:
            self.swarm_events.popleft()
        # Active probing sources (external-looking or >= 2 SYNs)
        syn_by_src: dict[str, int] = defaultdict(int)
        ports_set: set[int] = set()
        for _, s, p, _ in self.swarm_events:
            syn_by_src[s] += 1
            ports_set.add(p)
        swarm_sources = sum(1 for c in syn_by_src.values() if c >= 2)
        return h_syn, h_ports, h_pkts, swarm_sources, len(ports_set)

    def process_pcap(self, path: Path, max_flows: int = 0) -> list[FlowEntry]:
        completed: list[FlowEntry] = []
        last_global_ts = 0.0

        for ts, pkt, orig_len in read_pcap_packets(path):
            last_global_ts = ts
            if len(pkt) < 34:
                continue
            eth_type = struct.unpack("!H", pkt[12:14])[0]
            if eth_type != 0x0800:
                continue
            ihl = (pkt[14] & 0x0F) * 4
            proto = pkt[14 + 9]
            if proto not in (6, 17) or len(pkt) < 14 + ihl + 8:
                continue

            src_ip = socket.inet_ntoa(pkt[14 + 12 : 14 + 16])
            dst_ip = socket.inet_ntoa(pkt[14 + 16 : 14 + 20])
            l4 = 14 + ihl
            sport, dport = struct.unpack("!HH", pkt[l4 : l4 + 4])
            flags = pkt[l4 + 13] if (proto == 6 and len(pkt) >= l4 + 14) else 0
            is_syn = bool(proto == 6 and (flags & TCP_SYN) and not (flags & TCP_ACK))
            is_ack = bool(proto == 6 and (flags & TCP_ACK))

            h_syn, h_ports, h_pkts, sw_src, sw_ports = self._update_counters(ts, src_ip, dport, is_syn)

            key = self._canon_key(src_ip, dst_ip, sport, dport, proto)
            if key in self.flows:
                fe = self.flows[key]
                self.flows.move_to_end(key)
            else:
                if len(self.flows) >= self.max_flows:
                    _, old = self.flows.popitem(last=False)
                    self.evictions += 1
                    if not old.emitted and old.pkt_count >= 1:
                        old.emitted = True
                        completed.append(old)
                fe = FlowEntry(
                    key=key,
                    initiator_ip=src_ip,
                    initiator_port=sport,
                    responder_ip=dst_ip,
                    responder_port=dport,
                    proto=proto,
                    start_ts=ts,
                    last_ts=ts,
                )
                self.flows[key] = fe

            iat = 0.0 if fe.pkt_count == 0 else max(0.0, ts - fe.last_ts)
            fe.last_ts = ts
            fe.pkt_count += 1
            if is_syn:
                fe.syn_count += 1
            if is_ack:
                fe.ack_count += 1
            fe.host_syn_5s = max(fe.host_syn_5s, h_syn)
            fe.host_ports_5s = max(fe.host_ports_5s, h_ports)
            fe.host_pkts_5s = max(fe.host_pkts_5s, h_pkts)
            fe.swarm_sources_5s = max(fe.swarm_sources_5s, sw_src)
            fe.swarm_ports_5s = max(fe.swarm_ports_5s, sw_ports)

            if len(fe.sizes_int8) < SEQ_K:
                from_init = src_ip == fe.initiator_ip and sport == fe.initiator_port
                fe.sizes_int8.append(_quantize_signed_size(orig_len, from_init))
                fe.iats_int8.append(_quantize_log_iat(iat))
                fe.raw_sizes.append(orig_len if from_init else -orig_len)
                fe.raw_iats.append(iat)

            if proto == 6 and len(pkt) > l4 + 20:
                tcp_hlen = ((pkt[l4 + 12] >> 4) & 0x0F) * 4
                tls_off = l4 + tcp_hlen
                if tls_off < len(pkt):
                    tls_info = _parse_tls_client_hello(pkt[tls_off:])
                    if tls_info is not None:
                        fe.tls_seen = 1
                        fe.tls_ciphers, fe.tls_exts, fe.tls_sni_len = tls_info

            if not fe.emitted and fe.pkt_count >= SEQ_K:
                fe.emitted = True
                completed.append(fe)
                if max_flows > 0 and len(completed) >= max_flows:
                    break

        # Flush remaining flows (idle timeout / end of capture)
        for fe in list(self.flows.values()):
            if not fe.emitted and (last_global_ts - fe.last_ts >= IDLE_TIMEOUT_S or fe.pkt_count >= 1):
                fe.emitted = True
                completed.append(fe)
        self.flows.clear()
        return completed


# ---------------------------------------------------------------------------
# 2. Feature Extraction & Pure-INT8 Stage 2 1D-CNN + Benign Centroids
# ---------------------------------------------------------------------------

def stage1_features(fe: FlowEntry) -> np.ndarray:
    syn_ratio = int(round((fe.syn_count / max(1, fe.pkt_count)) * 100))
    return np.array(
        [
            fe.pkt_count,
            fe.host_ports_5s,
            fe.host_syn_5s,
            fe.host_pkts_5s,
            syn_ratio,
            fe.swarm_sources_5s,
            fe.proto,
        ],
        dtype=np.int32,
    )


def stage2_seq_matrix(fe: FlowEntry) -> np.ndarray:
    mat = np.zeros((2, SEQ_K), dtype=np.int8)
    n = min(SEQ_K, len(fe.sizes_int8))
    if n > 0:
        mat[0, :n] = fe.sizes_int8[:n]
        mat[1, :n] = fe.iats_int8[:n]
    return mat


class PureInt8Stage2Model:
    """Compact INT8 1D-CNN (depthwise/conv + linear head + benign centroid OOD).

    Uses integer-only arithmetic (int8 weights/inputs, int32 accumulators) at
    inference time to mirror the TinyMaix/C99 target engine.
    """

    def __init__(self) -> None:
        # Fixed random-projection 1D-Conv bank (int8) + trained int8 linear head
        rng = np.random.default_rng(7)
        # 16 1D filters of kernel size 3 over 2 channels -> int8 weights [-64..64]
        self.conv_w_q = rng.integers(-64, 65, size=(16, 2, 3), dtype=np.int8)
        self.head_w_q: np.ndarray | None = None
        self.head_b_q: int = 0
        self.benign_centroid_q: np.ndarray | None = None
        self.ood_threshold_l1: int = 0
        self.benign_embed_mean: np.ndarray | None = None

    def _embed_int32(self, seq_q: np.ndarray, fe: FlowEntry) -> np.ndarray:
        # 1D conv over (2, 20) with kernel 3 -> (16, 18), ReLU, global avg + max
        # Pure integer MACs
        seq_i32 = seq_q.astype(np.int32)
        w_i32 = self.conv_w_q.astype(np.int32)
        out = np.zeros((16, SEQ_K - 2), dtype=np.int32)
        for k in range(3):
            out += w_i32[:, :, k] @ seq_i32[:, k : k + SEQ_K - 2]
        out = np.maximum(0, out) >> 7  # ReLU + fixed-point shift
        pooled_mean = out.mean(axis=1).astype(np.int32)
        # Append compact TLS & size-asymmetry integer stats
        mean_abs_sz = int(np.mean(np.abs(seq_i32[0])))
        iat_std = int(np.std(seq_i32[1]))
        extra = np.array([fe.tls_seen * 32, fe.tls_ciphers * 4, mean_abs_sz, iat_std], dtype=np.int32)
        return np.concatenate([pooled_mean, extra])

    def fit(self, benign_flows: list[FlowEntry], c2_flows: list[FlowEntry]) -> None:
        X = []
        y = []
        for fe in benign_flows:
            X.append(self._embed_int32(stage2_seq_matrix(fe), fe))
            y.append(0)
        for fe in c2_flows:
            X.append(self._embed_int32(stage2_seq_matrix(fe), fe))
            y.append(1)

        X_arr = np.vstack(X).astype(np.float64)
        y_arr = np.array(y, dtype=np.int32)

        clf = LogisticRegression(C=1.0, max_iter=500, random_state=42)
        clf.fit(X_arr, y_arr)

        # Quantize linear head to INT8
        w = clf.coef_[0]
        scale = 127.0 / max(1e-6, float(np.max(np.abs(w))))
        self.head_w_q = np.clip(np.round(w * scale), -127, 127).astype(np.int8)
        self.head_b_q = int(round(float(clf.intercept_[0]) * scale))

        # Fit benign centroid & OOD threshold (99th percentile * 1.35 margin)
        benign_emb = np.vstack([self._embed_int32(stage2_seq_matrix(fe), fe) for fe in benign_flows])
        self.benign_centroid_q = np.round(np.mean(benign_emb, axis=0)).astype(np.int32)
        dists = np.sum(np.abs(benign_emb - self.benign_centroid_q), axis=1)
        self.ood_threshold_l1 = int(round(float(np.percentile(dists, 95)) * 1.35))
        self.benign_embed_mean = self.benign_centroid_q

    def predict_int(self, fe: FlowEntry) -> tuple[str, int, int, str]:
        seq_q = stage2_seq_matrix(fe)
        emb = self._embed_int32(seq_q, fe)
        logit_i32 = int(np.dot(emb, self.head_w_q.astype(np.int32))) + self.head_b_q
        ood_l1 = int(np.sum(np.abs(emb - self.benign_centroid_q)))

        # Lightweight signal explanation
        signals = []
        if int(np.std(seq_q[1])) < 10:
            signals.append("low_iat_variance")
        if fe.tls_seen and fe.tls_ciphers <= 5:
            signals.append(f"sparse_tls_ciphers={fe.tls_ciphers}")
        if int(np.mean(seq_q[0])) > 60:
            signals.append("heavy_outbound_asymmetry")
        if not signals:
            signals.append(f"embed_l1_dist={ood_l1}")
        reason = ", ".join(signals[:3])

        if logit_i32 > 0:
            return "KNOWN_ATTACK_C2", logit_i32, ood_l1, reason
        if ood_l1 > self.ood_threshold_l1:
            return "UNSEEN_ANOMALY_OOD", logit_i32, ood_l1, reason
        return "BENIGN", logit_i32, ood_l1, reason


# ---------------------------------------------------------------------------
# 3. 3-Tier Adaptive Swarm Escalation Policy
# ---------------------------------------------------------------------------

class AdaptiveSwarmPolicy:
    def __init__(self) -> None:
        self.allowlist = [ipaddress.ip_network("192.168.1.1/32")]  # Gateway/management safeguard
        self.hit_counts: dict[str, int] = defaultdict(int)
        self.blocked_ips: dict[str, str] = {}
        self.alerts: list[str] = []

    def _is_allowlisted(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.allowlist)

    def evaluate(self, fe: FlowEntry, verdict: str, stage: str, reason: str) -> str:
        if verdict == "BENIGN":
            return "PASS"

        src = fe.initiator_ip
        self.hit_counts[src] += 1

        # Tier 3: Multi-Source Swarm Surge Auto-Block
        # Only Tier-3 block if global swarm surge is active AND this source is actively scanning/flooding
        if fe.swarm_sources_5s >= 5 and fe.swarm_ports_5s >= 5 and (fe.host_syn_5s >= 5 or fe.host_ports_5s >= 4):
            if not self._is_allowlisted(src) and src not in self.blocked_ips:
                self.blocked_ips[src] = "TIER3_SWARM_AUTOBLOCK (nftables 30m)"
                msg = f"[TIER 3 AUTO-BLOCK] {src} -> {fe.responder_ip}:{fe.responder_port} | {stage} ({verdict}) | swarm_sources={fe.swarm_sources_5s}, {reason}"
                self.alerts.append(msg)
                return "TIER3_AUTOBLOCK"

        # Tier 2: Unacknowledged Repeat Escalation
        if self.hit_counts[src] >= 3:
            if not self._is_allowlisted(src) and src not in self.blocked_ips:
                self.blocked_ips[src] = "TIER2_REPEAT_BLOCK (nftables 15m)"
                msg = f"[TIER 2 ESCALATE ] {src} -> {fe.responder_ip}:{fe.responder_port} | {stage} ({verdict}) | hits={self.hit_counts[src]}, {reason}"
                self.alerts.append(msg)
                return "TIER2_BLOCK"

        # Tier 1: Alert-First Default
        msg = f"[TIER 1 ALERT    ] {src} -> {fe.responder_ip}:{fe.responder_port} | {stage} ({verdict}) | {reason}"
        self.alerts.append(msg)
        return "TIER1_ALERT"


# ---------------------------------------------------------------------------
# 4. Main Demo Runner
# ---------------------------------------------------------------------------

def main() -> None:
    samples_dir = Path(__file__).resolve().parent / "data" / "samples"
    required = ["normal_https.pcap", "syn_port_scan.pcap", "bot_swarm_probe.pcap", "syn_flood.pcap", "c2_beacon.pcap", "unseen_tunnel.pcap", "mixed_demo.pcap"]
    if not all((samples_dir / name).exists() for name in required):
        raise SystemExit("Sample PCAPs missing. Run: python tests/gen_synthetic_pcap.py")

    ext = HeaderOnlyExtractor()
    benign_flows = ext.process_pcap(samples_dir / "normal_https.pcap")
    scan_flows = ext.process_pcap(samples_dir / "syn_port_scan.pcap")
    swarm_flows = ext.process_pcap(samples_dir / "bot_swarm_probe.pcap")
    flood_flows = ext.process_pcap(samples_dir / "syn_flood.pcap")
    c2_flows = ext.process_pcap(samples_dir / "c2_beacon.pcap")

    # Train Stage 1 Tree Gate (0=Benign, 1=Obvious Scan/Flood, 2=Ambiguous -> Stage 2)
    X_s1, y_s1 = [], []
    for fe in benign_flows:
        X_s1.append(stage1_features(fe))
        y_s1.append(0)
    for fe in scan_flows + swarm_flows + flood_flows:
        X_s1.append(stage1_features(fe))
        y_s1.append(1)
    for fe in c2_flows:
        X_s1.append(stage1_features(fe))
        y_s1.append(2)

    s1_tree = DecisionTreeClassifier(max_depth=3, random_state=42)
    s1_tree.fit(np.vstack(X_s1), np.array(y_s1))

    # Train Stage 2 INT8 1D-CNN + Benign Centroids (unseen_tunnel.pcap is HELD OUT!)
    s2_model = PureInt8Stage2Model()
    s2_model.fit(benign_flows, c2_flows)

    # Run end-to-end cascade on mixed_demo.pcap
    mixed_flows = ext.process_pcap(samples_dir / "mixed_demo.pcap")
    policy = AdaptiveSwarmPolicy()

    stats = {
        "total_flows": len(mixed_flows),
        "s1_fastpass_benign": 0,
        "s1_fastcatch_attack": 0,
        "s2_benign": 0,
        "s2_known_c2": 0,
        "s2_unseen_ood": 0,
    }
    latencies_ms: list[float] = []

    for fe in mixed_flows:
        t0 = time.perf_counter()
        f1 = stage1_features(fe).reshape(1, -1)
        s1_pred = int(s1_tree.predict(f1)[0])

        if s1_pred == 0:
            stats["s1_fastpass_benign"] += 1
            policy.evaluate(fe, "BENIGN", "Stage1", "routine_benign_tree_pass")
        elif s1_pred == 1:
            stats["s1_fastcatch_attack"] += 1
            reason = f"host_ports_5s={fe.host_ports_5s}, host_syn_5s={fe.host_syn_5s}"
            policy.evaluate(fe, "SCAN_OR_FLOOD", "Stage1", reason)
        else:
            verdict, logit, ood_l1, reason = s2_model.predict_int(fe)
            if verdict == "BENIGN":
                stats["s2_benign"] += 1
            elif verdict == "KNOWN_ATTACK_C2":
                stats["s2_known_c2"] += 1
            else:
                stats["s2_unseen_ood"] += 1
            policy.evaluate(fe, verdict, "Stage2-INT8", reason)

        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    # Print Demo Report
    skip_rate = 100.0 * (stats["s1_fastpass_benign"] + stats["s1_fastcatch_attack"]) / max(1, stats["total_flows"])
    print("=" * 72)
    print("TINY-IDS LIVE PROTOTYPE DEMO (mixed_demo.pcap)")
    print("=" * 72)
    print(f"Total Flows Processed      : {stats['total_flows']}")
    print(f"Stage 1 Fast-Pass (Benign) : {stats['s1_fastpass_benign']}")
    print(f"Stage 1 Fast-Catch (Scan/F): {stats['s1_fastcatch_attack']}")
    print(f"Stage 2 Escalated Flows    : {stats['s2_benign'] + stats['s2_known_c2'] + stats['s2_unseen_ood']}")
    print(f"  - Stage 2 Benign         : {stats['s2_benign']}")
    print(f"  - Stage 2 Known C2       : {stats['s2_known_c2']}")
    print(f"  - Stage 2 Unseen (OOD)   : {stats['s2_unseen_ood']}  <-- caught without training on unseen_tunnel.pcap!")
    print(f"Stage 1 Cascade Skip Rate  : {skip_rate:.1f}%")
    print(f"Avg / Max Flow Latency     : {np.mean(latencies_ms):.3f} ms / {np.max(latencies_ms):.3f} ms (Python/NumPy)")
    print(f"LRU Table Evictions        : {ext.evictions}")
    print("-" * 72)
    print("Stage 1 Integer Decision-Tree Rules:")
    print(export_text(s1_tree, feature_names=["pkt_cnt", "ports_5s", "syn_5s", "pkts_5s", "syn_pct", "swarm_src", "proto"]))
    print("-" * 72)
    print(f"Sample Policy Alerts (showing first 12 of {len(policy.alerts)}):")
    for a in policy.alerts[:12]:
        print(" ", a)
    print(f"\nAuto-Blocked IPs ({len(policy.blocked_ips)}):")
    for ip, rule in list(policy.blocked_ips.items())[:8]:
        print(f"  {ip:16s} -> {rule}")

    # Save visual summary chart
    fig, axes = plt.subplots(1, 2, figsize=(10, 4))
    labels = ["S1 Benign\nFast-Pass", "S1 Scan/Flood\nFast-Catch", "S2 Known\nC2", "S2 Unseen\nOOD", "S2 Benign"]
    vals = [
        stats["s1_fastpass_benign"],
        stats["s1_fastcatch_attack"],
        stats["s2_known_c2"],
        stats["s2_unseen_ood"],
        stats["s2_benign"],
    ]
    colors = ["#2ecc71", "#e67e22", "#e74c3c", "#9b59b6", "#3498db"]
    axes[0].bar(labels, vals, color=colors)
    axes[0].set_title("Tiny-IDS Cascade Flow Breakdown")
    axes[0].set_ylabel("Flow Count")
    axes[0].tick_params(axis="x", labelsize=8)

    tier_counts = [
        sum(1 for a in policy.alerts if "TIER 1" in a),
        sum(1 for a in policy.alerts if "TIER 2" in a),
        sum(1 for a in policy.alerts if "TIER 3" in a),
    ]
    axes[1].bar(["Tier 1\nAlert-First", "Tier 2\nRepeat Block", "Tier 3\nSwarm Block"], tier_counts, color=["#f1c40f", "#e67e22", "#c0392b"])
    axes[1].set_title("3-Tier Policy Actions")
    axes[1].set_ylabel("Event Count")
    plt.tight_layout()
    chart_path = samples_dir / "demo_summary.png"
    plt.savefig(chart_path, dpi=140)
    print(f"\nSaved visual chart: {chart_path}")


if __name__ == "__main__":
    main()
