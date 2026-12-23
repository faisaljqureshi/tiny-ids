# Tiny-IDS

Lightweight, payload-agnostic intrusion detection for encrypted traffic, engineered to run in pure integer C on low-cost edge gateways (Raspberry Pi, Mini-PC, or OpenWrt-capable routers placed on the LAN side of an ISP ONU).

## Key Documents
- **Proposal (Print-Ready):** [Tiny-IDS_Project_Proposal_PrintReady.docx](Tiny-IDS_Project_Proposal_PrintReady.docx) ([Markdown source](Tiny-IDS_Project_Proposal.md))
- **Internal Engineering Spec:** [Technical_Blueprint.md](Technical_Blueprint.md)
- **Task Checklist:** [docs/TASKS.md](docs/TASKS.md)
- **Architecture Diagrams:** [architecture.svg](architecture.svg) (proposal view) | [architecture_technical.svg](architecture_technical.svg) (engineering view)

## Folder Structure

```text
7thSemesterProject/
├── src/
│   ├── extractor/       # Unified C99 header-only PCAP/libpcap extractor & bounded flow table
│   ├── stage1/          # Fast integer decision-tree gate (emlearn / C rules)
│   ├── stage2/          # INT8 depthwise 1D-CNN + benign-centroid anomaly head
│   └── policy/          # Alert-first logger & optional auto-expiring timed-ban policy
├── ml/
│   ├── preprocess/      # Dataset curation, anti-leakage splits, label mapping
│   ├── teacher/         # Full-flow teacher model (FP32 PyTorch)
│   ├── student/         # Early-packet student (Full->Early KD + centroids + INT8 QAT)
│   └── eval/            # Metrics (FPR, PR-AUC, macro-F1), unseen-attack & ablation scripts
├── data/
│   ├── raw/             # Local raw PCAP starter datasets (gitignored)
│   ├── processed/       # Extracted fixed-point matrices & splits (gitignored)
│   └── samples/         # Small synthetic / smoke-test PCAPs
├── deploy/
│   ├── docker/          # 128 MB RAM-capped reproducible benchmark container
│   ├── openwrt/         # OpenWrt cross-compile configs & service scripts
│   └── linux-gateway/   # Mini-PC / Raspberry Pi systemd service, bridge & optional nftables config
├── tests/               # Unit tests, Python-vs-C parity checks, synthetic traffic tests
└── docs/                # Additional technical notes & paper drafts
```

## Development Phases
- **Phase 0 (Next 2 Weeks — Kickoff):** Finalize proposal, grab a small starter PCAP set, and build the minimal C99 header-only extractor prototype.
- **Phase 1 (Weeks 1–4):** Curate stratified PCAP subsets, complete unified extractor, train Stage 1 fast filter and tree baselines.
- **Phase 2 (Weeks 5–8):** Train full-flow teacher, distill into early-packet student + anomaly check, quantize to INT8 and export pure C (`<500 KB`).
- **Phase 3 (Weeks 9–12):** Deploy on Linux edge gateway (Mini-PC / Raspberry Pi) + OpenWrt build + 128 MB Docker harness with alert-first logging.
- **Phase 4 (Weeks 13–16):** Replay benchmarks (`tcpreplay`), unseen-attack & cross-dataset evaluations, paper draft, and open-source release.

## Privacy & Ethics
Tiny-IDS captures packet headers only (discarding payloads immediately), uses no wall-clock time-of-day profiling, and runs **alert-first by default**. Any live lab testing uses only self-generated or explicitly authorized traffic.
