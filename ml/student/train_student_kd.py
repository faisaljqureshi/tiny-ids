"""Early-Packet Student with Full-to-Early Privileged KD, Benign Centroids, and INT8 C Export.

Exports the exact layer graph executed by src/stage2/stage2_cnn.c:
  Conv1d(2, 16, kernel_size=3) -> ReLU -> MeanPool -> Linear(16, 20) -> ReLU -> Linear head + L1 OOD
"""

from __future__ import annotations

import argparse
from pathlib import Path
import numpy as np

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch.utils.data import DataLoader, TensorDataset
except ImportError as exc:
    raise SystemExit("PyTorch is required for ml/student/train_student_kd.py. Install torch in Linux/WSL2 or Colab.") from exc


class EarlyStudentCNN(nn.Module):
    def __init__(self, num_classes: int = 3, embed_dim: int = 20) -> None:
        super().__init__()
        self.conv = nn.Conv1d(2, 16, kernel_size=3)
        self.proj = nn.Linear(16, embed_dim)
        self.head = nn.Linear(embed_dim, num_classes)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        h = F.relu(self.conv(x)).mean(dim=-1)
        emb = F.relu(self.proj(h))
        return self.head(emb), emb


def _quantize_int8(arr: np.ndarray) -> tuple[np.ndarray, float]:
    max_abs = max(1e-6, float(np.max(np.abs(arr))))
    scale = 127.0 / max_abs
    q = np.clip(np.round(arr * scale), -127, 127).astype(np.int8)
    return q, scale


def _format_i32_vec(arr: np.ndarray) -> str:
    return ", ".join(str(int(v)) for v in arr)


def export_c_header(
    out_path: Path,
    conv_w_q: np.ndarray,
    conv_b_q: np.ndarray,
    proj_w_q: np.ndarray,
    proj_b_q: np.ndarray,
    head_w_q: np.ndarray,
    head_b_q: int,
    centroid_q: np.ndarray,
    ood_thresh: int,
) -> None:
    lines = [
        "#ifndef TINYIDS_STAGE2_WEIGHTS_H",
        "#define TINYIDS_STAGE2_WEIGHTS_H",
        "",
        "#include <stdint.h>",
        "",
        "#define S2_FILTERS 16",
        "#define S2_EMB_DIM 20",
        "",
        "static const int8_t S2_CONV_W[S2_FILTERS][2][3] = {",
    ]
    for f in range(16):
        c0 = ", ".join(str(int(v)) for v in conv_w_q[f, 0])
        c1 = ", ".join(str(int(v)) for v in conv_w_q[f, 1])
        comma = "," if f < 15 else ""
        lines.append(f"    {{{{{c0}}}, {{{c1}}}}}{comma}")
    lines.append("};")
    lines.append("")
    lines.append("static const int32_t S2_CONV_B[S2_FILTERS] = {")
    lines.append("    " + _format_i32_vec(conv_b_q))
    lines.append("};")
    lines.append("")
    lines.append("static const int8_t S2_PROJ_W[S2_EMB_DIM][S2_FILTERS] = {")
    for i in range(20):
        row = ", ".join(str(int(v)) for v in proj_w_q[i])
        comma = "," if i < 19 else ""
        lines.append(f"    {{{row}}}{comma}")
    lines.append("};")
    lines.append("")
    lines.append("static const int32_t S2_PROJ_B[S2_EMB_DIM] = {")
    lines.append("    " + _format_i32_vec(proj_b_q))
    lines.append("};")
    lines.append("")
    lines.append("static const int8_t S2_HEAD_W[S2_EMB_DIM] = {")
    lines.append("    " + ", ".join(str(int(v)) for v in head_w_q))
    lines.append("};")
    lines.append(f"static const int32_t S2_HEAD_B = {int(head_b_q)};")
    lines.append("")
    lines.append("static const int32_t S2_BENIGN_CENTROID[S2_EMB_DIM] = {")
    lines.append("    " + _format_i32_vec(centroid_q))
    lines.append("};")
    lines.append(f"static const int32_t S2_OOD_THRESHOLD_L1 = {int(ood_thresh)};")
    lines.append("")
    lines.append("#endif")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _int_forward_batch(
    X_q: np.ndarray,
    conv_w_q: np.ndarray,
    conv_b_q: np.ndarray,
    proj_w_q: np.ndarray,
    proj_b_q: np.ndarray,
) -> np.ndarray:
    """Exact integer simulation matching src/stage2/stage2_cnn.c for centroid calibration."""
    n = X_q.shape[0]
    steps = X_q.shape[2] - 2
    out_emb = np.zeros((n, 20), dtype=np.int32)
    for idx in range(n):
        h = np.zeros(16, dtype=np.int32)
        for f in range(16):
            s = 0
            for t in range(steps):
                acc = int(conv_b_q[f])
                for k in range(3):
                    acc += int(conv_w_q[f, 0, k]) * int(X_q[idx, 0, t + k])
                    acc += int(conv_w_q[f, 1, k]) * int(X_q[idx, 1, t + k])
                if acc < 0:
                    acc = 0
                s += (acc >> 7)
            h[f] = s // steps
        for i in range(20):
            pacc = int(proj_b_q[i]) + int(np.dot(proj_w_q[i].astype(np.int32), h))
            if pacc < 0:
                pacc = 0
            out_emb[idx, i] = (pacc >> 7)
    return out_emb


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", type=Path, default=Path("data/processed/splits.npz"))
    parser.add_argument("--teacher", type=Path, default=Path("data/processed/teacher.pt"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/student_kd.pt"))
    parser.add_argument("--export-c", type=Path, default=Path("src/stage2/stage2_weights.h"))
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--temp", type=float, default=3.0)
    parser.add_argument("--no-kd", action="store_true", help="Train student without teacher KD (ablation baseline).")
    args = parser.parse_args()

    d = np.load(args.splits)
    X_q = d["X_s2_train"].astype(np.int32)
    X_tr = torch.tensor(d["X_s2_train"], dtype=torch.float32) / 127.0
    y_tr = torch.tensor(d["y_train"], dtype=torch.long)

    if args.no_kd:
        t_logits = torch.zeros((len(y_tr), 3), dtype=torch.float32)
    else:
        t_ckpt = torch.load(args.teacher, weights_only=False)
        t_logits = torch.tensor(t_ckpt["teacher_logits_train"], dtype=torch.float32)

    loader = DataLoader(TensorDataset(X_tr, y_tr, t_logits), batch_size=32, shuffle=True)
    student = EarlyStudentCNN()
    opt = torch.optim.AdamW(student.parameters(), lr=2e-3)

    student.train()
    for _ in range(args.epochs):
        for xb, yb, tlb in loader:
            opt.zero_grad()
            s_logits, _ = student(xb)
            ce = F.cross_entropy(s_logits, yb)
            if args.no_kd:
                loss = ce
            else:
                kd = F.kl_div(
                    F.log_softmax(s_logits / args.temp, dim=-1),
                    F.softmax(tlb / args.temp, dim=-1),
                    reduction="batchmean",
                ) * (args.temp ** 2)
                loss = 0.5 * ce + 0.5 * kd
            loss.backward()
            opt.step()

    student.eval()
    conv_w_q, scale_conv = _quantize_int8(student.conv.weight.detach().numpy())
    conv_b_q = np.round(student.conv.bias.detach().numpy() * scale_conv * 127.0).astype(np.int32)

    proj_w_q, scale_proj = _quantize_int8(student.proj.weight.detach().numpy())
    # Input to proj in C is h = mean(relu(acc >> 7)) ~ (scale_conv * h_float)
    proj_b_q = np.round(student.proj.bias.detach().numpy() * scale_proj * scale_conv).astype(np.int32)

    # Calibrate benign centroid and OOD threshold directly in the EXACT integer C embedding space
    benign_mask = (d["y_train"] == 0)
    benign_emb_int = _int_forward_batch(X_q[benign_mask], conv_w_q, conv_b_q, proj_w_q, proj_b_q)
    centroid_q = np.round(np.mean(benign_emb_int, axis=0)).astype(np.int32)
    dists = np.sum(np.abs(benign_emb_int - centroid_q), axis=1)
    ood_thresh = int(round(float(np.percentile(dists, 95)) * 1.35))

    # Attack-vs-benign linear projection (class 2 - class 0) quantized to INT8
    w_diff = (student.head.weight[2] - student.head.weight[0]).detach().numpy()
    b_diff = float((student.head.bias[2] - student.head.bias[0]).detach().item())
    head_w_q, scale_h = _quantize_int8(w_diff)
    emb_scale = (scale_conv * scale_proj) / 128.0
    head_b_q = int(round(b_diff * scale_h * emb_scale))

    export_c_header(
        args.export_c,
        conv_w_q, conv_b_q,
        proj_w_q, proj_b_q,
        head_w_q, head_b_q,
        centroid_q, max(80, ood_thresh),
    )
    torch.save(
        {
            "state_dict": student.state_dict(),
            "benign_centroid_int": centroid_q,
            "ood_threshold_l1": max(80, ood_thresh),
            "used_kd": not args.no_kd,
        },
        args.out,
    )
    mode = "non-distilled baseline" if args.no_kd else "KD student"
    print(f"Saved {mode} to {args.out} and exported aligned INT8 C header to {args.export_c}")


if __name__ == "__main__":
    main()
