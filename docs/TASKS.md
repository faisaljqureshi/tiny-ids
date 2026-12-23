# Tiny-IDS: Step-by-Step Task List

A bandwidth-aware checklist split between **tasks you can finish right now at university (3 Mbps, zero large downloads)** and **tasks to run once you're back home on a fast connection**.

---

## Stage 0 — Do Right Now (Zero Heavy Downloads, 3 Mbps Friendly)
- [ ] Print and submit [Tiny-IDS_Project_Proposal_PrintReady.docx](../Tiny-IDS_Project_Proposal_PrintReady.docx) to your professor for approval (log any supervisor feedback in `docs/`).
- [ ] Initialize the Git repository (`git init`) and make the first clean commit of the proposal, blueprint, folder structure, and `.gitignore`.
- [ ] Write a tiny Python synthetic PCAP generator (`tests/gen_synthetic_pcap.py`) using stdlib only—producing small test captures for normal HTTPS-like flows, SYN port scans, **multi-source coordinated bot-swarm probing**, burst floods, and C2-like beacons.
- [ ] Write the pure C99 offline PCAP header-only extractor (`src/extractor/`) with:
  - Header-only parsing (first 64–96 bytes; payload ignored immediately)
  - Fixed-size bounded LRU flow table
  - 5-second per-source-IP sliding counters **+ aggregate swarm-activity counters** (unique dst ports, active probing sources, new flows, SYN rate)
  - Dual trigger (`K=20` packets *or* idle timeout)
  - `2×20` INT8 `(signed_size, quantized_log_IAT)` sequence output + Stage 1 summary counts
  - Zero external libraries needed for offline `.pcap` reading

---

## Stage 1 — Home Setup (Once Back on Fast Internet)
- [ ] Set up your Linux test environment:
  - Install **VMware Workstation Pro** (free for personal use) or **VirtualBox** with an **Ubuntu Server VM** (2 virtual NICs for realistic WAN/LAN bridge testing), **and/or**
  - Enable **WSL2 Ubuntu** for fast daily C builds.
- [ ] Inside Linux VM / WSL, install core build, capture, and ML tools:
  - System/C: `gcc`, `make`, `libpcap-dev`, `tcpdump`, `tcpreplay`, `docker`
  - Python ML: `pytorch`, `scikit-learn`, `numpy`, `emlearn`
- [ ] Download a **small starter PCAP pack (~200–500 MB)** into `data/raw/`:
  - Selected benign + malware `.pcap` files from **USTC-TFC2016**
  - Small attack + benign `.pcap` files from **CIC-IoT-2023** and **Edge-IIoTset**

---

## Stage 2 — Phase 0 Working Prototype (End-to-End Vertical Slice)
- [ ] Compile and test `src/extractor/` against both synthetic PCAPs and starter dataset PCAPs; verify **zero IP / MAC / TTL / time-of-day leakage** in exported features.
- [ ] Build the anti-leakage **host/capture-grouped** train/val/test split script (`ml/preprocess/`).
- [ ] Train **Stage 1** fast integer decision-tree gate + tree baselines (`ml/preprocess/`), export C code to `src/stage1/`, and verify ~85–95% routine benign fast-pass rate.
- [ ] Train the offline **Full-Flow Teacher** (`ml/teacher/`) and **Early-Packet Student** (`ml/student/`) both *with* and *without* Full-to-Early KD.
- [ ] Fit compact **benign centroids** on the student's penultimate layer for unseen-attack scoring.
- [ ] Apply **INT8 quantization**, confirm combined model size `<500 KB`, and export weights to `src/stage2/`.
- [ ] Implement the **3-tier adaptive escalation policy** (`src/policy/`): alert-first default, unacknowledged repeat timeout escalation (15–30 min auto-expiring), and large-swarm auto-block threshold with VPN/LAN safeguards—and link the standalone `tinyids` binary.

---

## Stage 3 — VM & 128 MB Docker Benchmarking
- [ ] Add live `libpcap` capture hook (`snaplen=96`, promiscuous mode) to `src/extractor/`, reusing the exact same flow-processing core.
- [ ] Build the **128 MB RAM-capped Docker container** (`deploy/docker/`).
- [ ] Run `tcpreplay` benchmarks inside the Linux VM (`veth` pair or 2-NIC virtual bridge), recording:
  - Stage 1 / Stage 2 / average latency (ms/flow)
  - Peak RSS RAM (MB), CPU (%), and binary/model flash size (KB)
  - Stage 1 skip rate (%) and packet drop rate (%)
- [ ] Run the full offline evaluation suite (`ml/eval/`): macro-F1, **FPR**, PR-AUC, leave-one-family-out unseen-attack test, cross-dataset transfer, and ablation table.

---

## Stage 4 — Physical Hardware Deployment & Final Deliverables (Post-Prototype)
- [ ] Select physical edge hardware:
  - Used x86 **Mini-PC** (+ USB-GbE dongle, running Pi-hole + WireGuard VPN + Tiny-IDS in Router or Transparent Bridge mode behind Huawei ONU), **and/or**
  - **D-Link DIR-853 Rev A3** (confirm exact `A3` sticker before flashing OpenWrt `ramips/mt7621`).
- [ ] Deploy `tinyids` via `deploy/linux-gateway/` or `deploy/openwrt/`, validate live alert-first behavior on authorized lab traffic, and verify no false lockouts on legitimate remote RDP/VPN sessions.
- [ ] Complete final research paper draft and polish open-source repository for submission.
