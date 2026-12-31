"""Early-Packet Student with Full-to-Early Privileged KD, Benign Centroids, and INT8 C Export."""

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


def export_c_header(
    out_path: Path,
    conv_w_q: np.ndarray,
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
    lines.append("static const int8_t S2_HEAD_W[S2_EMB_DIM] = {")
    lines.append("    " + ", ".join(str(int(v)) for v in head_w_q))
    lines.append("};")
    lines.append(f"static const int32_t S2_HEAD_B = {int(head_b_q)};")
    lines.append("")
    lines.append("static const int32_t S2_BENIGN_CENTROID[S2_EMB_DIM] = {")
    lines.append("    " + ", ".join(str(int(v)) for v in centroid_q))
    lines.append("};")
    lines.append(f"static const int32_t S2_OOD_THRESHOLD_L1 = {int(ood_thresh)};")
    lines.append("")
    lines.append("#endif")
    out_path.write_text("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", type=Path, default=Path("data/processed/splits.npz"))
    parser.add_argument("--teacher", type=Path, default=Path("data/processed/teacher.pt"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/student_kd.pt"))
    parser.add_argument("--export-c", type=Path, default=Path("src/stage2/stage2_weights.h"))
    parser.add_argument("--epochs", type=int, default=25)
    parser.add_argument("--temp", type=float, default=3.0)
    args = parser.parse_args()

    d = np.load(args.splits)
    t_ckpt = torch.load(args.teacher, weights_only=False)

    X_tr = torch.tensor(d["X_s2_train"], dtype=torch.float32) / 127.0
    y_tr = torch.tensor(d["y_train"], dtype=torch.long)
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
            kd = F.kl_div(
                F.log_softmax(s_logits / args.temp, dim=-1),
                F.softmax(tlb / args.temp, dim=-1),
                reduction="batchmean",
            ) * (args.temp ** 2)
            loss = 0.5 * ce + 0.5 * kd
            loss.backward()
            opt.step()

    student.eval()
    with torch.no_grad():
        _, emb_all = student(X_tr)
        benign_emb = emb_all[y_tr == 0].numpy()
        centroid = np.mean(benign_emb, axis=0)
        dists = np.sum(np.abs(benign_emb - centroid), axis=1)
        ood_thresh = int(round(float(np.percentile(dists, 95)) * 135.0))

    conv_w_q, _ = _quantize_int8(student.conv.weight.detach().numpy())
    # Attack-vs-benign linear projection (class 2 - class 0) quantized to INT8
    w_diff = (student.head.weight[2] - student.head.weight[0]).detach().numpy()
    b_diff = float((student.head.bias[2] - student.head.bias[0]).detach().item())
    head_w_q, scale_h = _quantize_int8(w_diff)
    head_b_q = int(round(b_diff * scale_h))
    centroid_q = np.round(centroid * 100.0).astype(np.int32)

    export_c_header(args.export_c, conv_w_q, head_w_q, head_b_q, centroid_q, max(80, ood_thresh))
    torch.save({"state_dict": student.state_dict(), "benign_centroid": centroid}, args.out)
    print(f"Saved KD student to {args.out} and exported INT8 C header to {args.export_c}")


if __name__ == "__main__":
    main()
