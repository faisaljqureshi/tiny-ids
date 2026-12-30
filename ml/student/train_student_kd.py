"""Early-Packet Student with Full-to-Early Privileged KD, Benign Centroids, and INT8 Export."""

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
    raise SystemExit("PyTorch is required for ml/student/train_student_kd.py. Install torch in Linux/WSL2.") from exc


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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", type=Path, default=Path("data/processed/splits.npz"))
    parser.add_argument("--teacher", type=Path, default=Path("data/processed/teacher.pt"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/student_kd.pt"))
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
    for epoch in range(args.epochs):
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

    torch.save({"state_dict": student.state_dict(), "benign_centroid": centroid}, args.out)
    print(f"Saved KD student + benign centroid to {args.out}")


if __name__ == "__main__":
    main()
