"""Full-Flow Teacher Model (FP32 PyTorch 1D-CNN) for Tiny-IDS.

Trains on full completed flows (up to 200 packets) to produce soft probability
targets and penultimate embeddings for Full-to-Early Privileged Knowledge
Distillation into the Stage 2 Student.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import numpy as np

try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
except ImportError as exc:
    raise SystemExit("PyTorch is required for ml/teacher/train_teacher.py. Install torch in Linux/WSL2.") from exc


class FullFlowTeacherCNN(nn.Module):
    def __init__(self, num_classes: int = 3, embed_dim: int = 32) -> None:
        super().__init__()
        self.backbone = nn.Sequential(
            nn.Conv1d(2, 32, kernel_size=5, padding=2),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Conv1d(32, 64, kernel_size=5, padding=2),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(1),
        )
        self.proj = nn.Linear(64, embed_dim)
        self.head = nn.Linear(embed_dim, num_classes)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        h = self.backbone(x).squeeze(-1)
        emb = torch.relu(self.proj(h))
        logits = self.head(emb)
        return logits, emb


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", type=Path, default=Path("data/processed/splits.npz"))
    parser.add_argument("--out", type=Path, default=Path("data/processed/teacher.pt"))
    parser.add_argument("--epochs", type=int, default=20)
    args = parser.parse_args()

    d = np.load(args.splits)
    if "X_teacher_train" in d:
        print(f"Using full-flow privileged tensor X_teacher_train {d['X_teacher_train'].shape}")
        X_tr = torch.tensor(d["X_teacher_train"], dtype=torch.float32) / 127.0
    else:
        print(
            "WARNING: X_teacher_train not found in splits.npz; falling back to early-packet X_s2_train. "
            "Add full-flow sequences (<=200 pkts) for true Full-to-Early Privileged KD."
        )
        X_tr = torch.tensor(d["X_s2_train"], dtype=torch.float32) / 127.0
    y_tr = torch.tensor(d["y_train"], dtype=torch.long)

    loader = DataLoader(TensorDataset(X_tr, y_tr), batch_size=32, shuffle=True)
    model = FullFlowTeacherCNN(num_classes=3, embed_dim=32)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    loss_fn = nn.CrossEntropyLoss()

    model.train()
    for epoch in range(args.epochs):
        total_loss = 0.0
        for xb, yb in loader:
            opt.zero_grad()
            logits, _ = model(xb)
            loss = loss_fn(logits, yb)
            loss.backward()
            opt.step()
            total_loss += float(loss.item())
        if (epoch + 1) % 5 == 0:
            print(f"Epoch {epoch+1:02d}/{args.epochs} loss={total_loss/max(1, len(loader)):.4f}")

    model.eval()
    with torch.no_grad():
        t_logits, t_emb = model(X_tr)
    torch.save(
        {
            "state_dict": model.state_dict(),
            "teacher_logits_train": t_logits.numpy(),
            "teacher_emb_train": t_emb.numpy(),
        },
        args.out,
    )
    print(f"Saved teacher checkpoint to {args.out}")


if __name__ == "__main__":
    main()
