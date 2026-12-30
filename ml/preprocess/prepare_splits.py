"""Anti-leakage dataset splitting & Stage 1 integer decision-tree trainer.

Groups flows by capture file / source host so the same host or capture session
never spans train and test splits, and strips identifying fields (IPs, MACs,
TTLs, ephemeral source ports, wall-clock timestamps).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import numpy as np
from sklearn.model_selection import GroupShuffleSplit
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from run_demo import HeaderOnlyExtractor, stage1_features, stage2_seq_matrix


def build_dataset(pcap_manifest: list[tuple[Path, int, str]]) -> dict[str, np.ndarray]:
    """Extract leakage-free matrices from a list of (pcap_path, label, group_id)."""
    ext = HeaderOnlyExtractor()
    s1_feats, s2_seqs, tls_meta, labels, groups = [], [], [], [], []

    for pcap_path, label, group_id in pcap_manifest:
        flows = ext.process_pcap(pcap_path)
        for fe in flows:
            s1_feats.append(stage1_features(fe))
            s2_seqs.append(stage2_seq_matrix(fe))
            tls_meta.append([fe.tls_seen, fe.tls_ciphers, fe.tls_exts, fe.tls_sni_len])
            labels.append(label)
            groups.append(group_id)

    return {
        "X_s1": np.vstack(s1_feats).astype(np.int32),
        "X_s2_seq": np.stack(s2_seqs).astype(np.int8),
        "X_tls": np.array(tls_meta, dtype=np.int32),
        "y": np.array(labels, dtype=np.int64),
        "groups": np.array(groups),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=ROOT / "data" / "processed")
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    samples = ROOT / "data" / "samples"
    manifest = [
        (samples / "normal_https.pcap", 0, "cap_benign"),
        (samples / "syn_port_scan.pcap", 1, "cap_scan"),
        (samples / "bot_swarm_probe.pcap", 1, "cap_swarm"),
        (samples / "syn_flood.pcap", 1, "cap_flood"),
        (samples / "c2_beacon.pcap", 2, "cap_c2"),
    ]
    data = build_dataset(manifest)

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    train_idx, val_idx = next(splitter.split(data["X_s1"], data["y"], data["groups"]))

    np.savez_compressed(
        args.out_dir / "splits.npz",
        X_s1_train=data["X_s1"][train_idx],
        X_s2_train=data["X_s2_seq"][train_idx],
        X_tls_train=data["X_tls"][train_idx],
        y_train=data["y"][train_idx],
        X_s1_val=data["X_s1"][val_idx],
        X_s2_val=data["X_s2_seq"][val_idx],
        X_tls_val=data["X_tls"][val_idx],
        y_val=data["y"][val_idx],
    )

    tree = DecisionTreeClassifier(max_depth=4, random_state=42)
    tree.fit(data["X_s1"][train_idx], data["y"][train_idx])
    val_acc = float(tree.score(data["X_s1"][val_idx], data["y"][val_idx]))
    (args.out_dir / "stage1_metrics.json").write_text(json.dumps({"val_acc": val_acc}, indent=2))
    print(f"Saved splits.npz and Stage 1 tree metrics (val_acc={val_acc:.3f})")


if __name__ == "__main__":
    main()
