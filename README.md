# Tiny-IDS

**A lightweight, privacy-preserving security guard for low-cost routers and edge gateways.**

Tiny-IDS detects cyberattacks in encrypted internet traffic—without decrypting your messages, without needing a GPU or cloud subscription, and using less than **16 MB of RAM**.

![Tiny-IDS 3D Simulation Preview](docs/images/simulation_preview_textured.jpg)

---

## Project Team

| Name | Roll Number | Role | GitHub |
| :--- | :--- | :--- | :--- |
| **Abdul Raffy** | `F23BARIN1E02138` | Head Contributor | [@Raffy0-1](https://github.com/Raffy0-1/) |
| **Faisal Jabbar** | `F23BARIN1E02129` | Head Contributor | [@faisaljqureshi](https://github.com/faisaljqureshi) |
| **Muhammad Adil Nawaz** | `F23BARIN1E02127` | Member | — |
| **Ghulam Yaseen** | `F23BARIN1E02101` | Member | — |
| **Muhammad Abdullah** | `F23BARIN1E02123` | Member | — |

---

## What Problem Does It Solve? (Zero Networking Knowledge Needed)

1. **Your internet traffic is locked (encrypted):** Almost every website and app today locks data inside encryption (HTTPS). Traditional security tools try to open and read the message—which breaks privacy and slows down your connection.
2. **Home & small-office routers are weak:** A typical router has very little memory (~128 MB RAM) and no graphics card, so heavy AI security tools cannot run on it.

### The Core Idea: "The Envelope, Not the Letter"
Tiny-IDS **never** reads your private messages. It only looks at the outside **envelope** of each data packet (the first 96 bytes): *who is talking, how big each chunk is, and how fast they arrive*. Hackers, port scanners, and malware beacons have very different envelope patterns than normal web browsing.

![How Tiny-IDS Works](docs/images/how_it_works_simple.svg)

---

## Current Project Status

### What Is Working Right Now
- **Pure C99 Edge Engine (`src/`):** Compiled cleanly with `-std=c99 -O2 -Wall -Wextra -Werror` into a **`23.2 KB` offline binary** (`23.6 KB` with live `libpcap` + `nftables` firewall support).
- **128 MB RAM-Capped Docker MVP (`deploy/docker/`):**
  - Replayed live traffic (`1,673` packets at **`9.99 Mbps` / `23,633 pps`**) across virtual Ethernet (`veth0 ↔ veth1`) with **`0` failed packets**.
  - Processed real malware traffic (`USTC-TFC2016/Malware/Tinba.pcap`, `9,158` flows) inside a strict `128 MB` RAM cap.
- **Working Python Prototype & Tests (`run_demo.py`, `tests/`):**
  - Generates 7 synthetic test captures (`normal_https`, `syn_port_scan`, `bot_swarm_probe`, `syn_flood`, `c2_beacon`, `unseen_tunnel`, `mixed_demo`).
  - Achieves **96.4% Stage 1 fast-gate efficiency** and catches **100%** of both known C2 beacons and held-out unseen zero-day tunnels in the demo.
- **Real Dataset & Trained Checkpoints:**
  - Starter `USTC-TFC2016` dataset (~59.6 MB) downloaded locally in `data/raw/USTC-TFC2016/`.
  - Initial PyTorch Teacher (`teacher.pt`, ~103 KB) and Distilled Student (`student_kd.pt`, ~5.2 KB) trained on Google Colab and saved in `data/processed/`.
- **Interactive 3D Web Simulation (`deploy/sim3d/`):** 60 FPS low-spec WebGL visualization of the entire pipeline.
- **Layman Presentation Guide (`docs/Tiny-IDS_Layman_Guide.pdf`):** Printable 3-page zero-jargon PDF.

![Tiny-IDS Demo Results](data/samples/demo_summary.png)

### What Remains for Final Production
1. **Train on Full Real Datasets & Export C Weights:** Feed `USTC-TFC2016` + a stratified `CIC-IoT-2023` subset through `ml/preprocess/prepare_splits.py` → `train_teacher.py` → `train_student_kd.py` with INT8 QAT + `emlearn`, and export the trained weights into `src/stage1/` and `src/stage2/` (replacing the current placeholder weights).
2. **Python-vs-C Parity & Full Evaluation:** Add bit-exact parity tests in `tests/` and run the full evaluation matrix (FPR, PR-AUC, macro-F1, unseen-attack recall, and ablation table) in `ml/eval/evaluate.py`.
3. **Physical Hardware Deployment:** Deploy on a **Dual-NIC x86 Mini-PC** (or OpenWrt `mipsel_24kc` router) behind the ISP modem in Transparent Bridge Mode and benchmark `tcpreplay` at 10 / 50 / 100 Mbps.

![Hardware Deployment](docs/images/hardware_deployment.svg)

---

## How to Run (Easy Step-by-Step)

### 1. Run the Python Demo (Windows / Linux / macOS)
```powershell
python tests/gen_synthetic_pcap.py
python run_demo.py
python tests/test_pipeline.py
```

### 2. Launch the Interactive 3D Simulation
```powershell
python -m http.server 8765 --directory deploy/sim3d
```
Then open **http://localhost:8765** in your browser. Drag to rotate, scroll to zoom, and click any attack scenario on the left.

### 3. Run the Compiled C99 Engine in 128 MB Docker
```powershell
# Build and run live-capture MVP (virtual Ethernet + tcpreplay at 10 Mbps)
docker build -t tinyids-mvp -f deploy/docker/Dockerfile.mvp .
docker run --rm --cap-add=NET_ADMIN --memory=128m --memory-swap=128m --cpus=1 tinyids-mvp data/samples/mixed_demo.pcap
```

---

## Folder Structure

```text
Tiny-IDS/
├── src/
│   ├── extractor/       # Pure C99 header-only PCAP/libpcap extractor & 4,096-flow LRU table
│   ├── stage1/          # Fast integer decision-tree gate
│   ├── stage2/          # INT8 1D-CNN + benign-centroid anomaly (OOD) head
│   └── policy/          # 3-tier alert-first & auto-expiring nftables firewall policy
├── ml/
│   ├── preprocess/      # Anti-leakage grouped splits & Stage 1 tree trainer
│   ├── teacher/         # Full-flow PyTorch Teacher
│   ├── student/         # Early-packet Distilled Student + benign centroids
│   └── eval/            # FPR, PR-AUC, macro-F1 & unseen-attack evaluation
├── data/
│   ├── raw/             # Local PCAP datasets (USTC-TFC2016, gitignored)
│   ├── processed/       # Splits & trained checkpoints (gitignored)
│   └── samples/         # Synthetic test PCAPs & demo summary chart
├── deploy/
│   ├── docker/          # 128 MB RAM-capped benchmark & live-capture MVP containers
│   ├── linux-gateway/   # Dual-NIC Mini-PC systemd service & nftables config
│   ├── openwrt/         # OpenWrt package Makefile (mipsel_24kc)
│   └── sim3d/           # Low-spec 3D WebGL architecture simulation
├── tests/               # Synthetic PCAP generator & automated pipeline tests
└── docs/                # Layman PDF guide, diagrams, gap tracker & task checklist
```

---

## Architecture Diagrams

### Proposal Overview
![Tiny-IDS Proposal Architecture](architecture.svg)

### Technical Pipeline
![Tiny-IDS Technical Architecture](architecture_technical.svg)

---

## Key Documents
- **Layman Presentation Guide (PDF):** [docs/Tiny-IDS_Layman_Guide.pdf](docs/Tiny-IDS_Layman_Guide.pdf)
- **Project Proposal:** [Tiny-IDS_Project_Proposal.md](Tiny-IDS_Project_Proposal.md) ([PDF](Tiny-IDS_Project_Proposal_PrintReady.pdf))
- **Technical Engineering Blueprint:** [Technical_Blueprint.md](Technical_Blueprint.md)
- **Gaps & Production Checklist:** [docs/DEMO_GAPS_AND_TODO.md](docs/DEMO_GAPS_AND_TODO.md) | [docs/TASKS.md](docs/TASKS.md)
- **Architecture Diagrams:** [architecture.svg](architecture.svg) | [architecture_technical.svg](architecture_technical.svg)
