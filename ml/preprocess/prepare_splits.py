"""Anti-leakage dataset splitting & Stage 1 integer decision-tree trainer.

Loads synthetic captures (data/samples/) and, when present, real encrypted
traffic captures (data/raw/USTC-TFC2016/). Groups flows by capture + source
host so no host or session spans train and validation splits.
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


def build_dataset(pcap_manifest: list[tuple[Path, int, str, int]]) -> dict[str, np.ndarray]:
    """Extract leakage-free matrices from (pcap_path, label, group_prefix, max_flows)."""
    s1_feats, s2_seqs, tls_meta, labels, groups = [], [], [], [], []

    for pcap_path, label, group_prefix, max_flows in pcap_manifest:
        if not pcap_path.exists():
            continue
        ext = HeaderOnlyExtractor()
        flows = ext.process_pcap(pcap_path, max_flows=max_flows)
        if max_flows > 0 and len(flows) > max_flows:
            flows = flows[:max_flows]
        for fe in flows:
            s1_feats.append(stage1_features(fe))
            s2_seqs.append(stage2_seq_matrix(fe))
            tls_meta.append([fe.tls_seen, fe.tls_ciphers, fe.tls_exts, fe.tls_sni_len])
            labels.append(label)
            groups.append(f"{group_prefix}_{fe.initiator_ip}")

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
    parser.add_argument("--max-flows-per-pcap", type=int, default=600)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    samples = ROOT / "data" / "samples"
    manifest: list[tuple[Path, int, str, int]] = [
        (samples / "normal_https.pcap", 0, "syn_benign", 0),
        (samples / "syn_port_scan.pcap", 1, "syn_scan", 0),
        (samples / "bot_swarm_probe.pcap", 1, "syn_swarm", 0),
        (samples / "syn_flood.pcap", 1, "syn_flood", 0),
        (samples / "c2_beacon.pcap", 2, "syn_c2", 0),
    ]

    ustc = ROOT / "data" / "raw" / "USTC-TFC2016"
    ustc_files = [
        (ustc / "Benign" / "Gmail.pcap", 0, "ustc_gmail", args.max_flows_per_pcap),
        (ustc / "Benign" / "Outlook.pcap", 0, "ustc_outlook", args.max_flows_per_pcap),
        (ustc / "Benign" / "Skype.pcap", 0, "ustc_skype", args.max_flows_per_pcap),
        (ustc / "Malware" / "Miuref.pcap", 2, "ustc_miuref", args.max_flows_per_pcap),
        (ustc / "Malware" / "Tinba.pcap", 2, "ustc_tinba", args.max_flows_per_pcap),
        (ustc / "Malware" / "Zeus.pcap", 2, "ustc_zeus", args.max_flows_per_pcap),
    ]
    used_ustc = sum(1 for p, _, _, _ in ustc_files if p.exists())
    manifest.extend(ustc_files)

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
    info = {
        "val_acc": val_acc,
        "train_flows": int(len(train_idx)),
        "val_flows": int(len(val_idx)),
        "ustc_pcaps_loaded": used_ustc,
    }
    (args.out_dir / "stage1_metrics.json").write_text(json.dumps(info, indent=2))
    print(f"Saved splits.npz ({info['train_flows']} train / {info['val_flows']} val, ustc_pcaps={used_ustc}, s1_val_acc={val_acc:.3f})")


if __name__ == "__main__":
    main()
