# Tiny-IDS: Technical Engineering Blueprint

> *Internal engineering specification accompanying Tiny-IDS_Project_Proposal.docx. Keeps detailed target numbers, low-level kernel/chip choices, and stress-test plans separate from the committee-facing proposal.*

**Two-stage payload-agnostic intrusion detection for encrypted traffic, engineered to run in pure integer C on low-cost routers**

*Proposed by: Faisal Jabbar | Programme: BS Artificial Intelligence | Date: December 2026*

---

## 1. Summary in Plain Words

Most internet traffic is now encrypted (HTTPS/TLS 1.3, QUIC, and DNS-over-HTTPS), so a router cannot inspect packet contents. At the same time, most AI-based security tools are far too large and slow to run on a cheap home or small-ISP router. **Tiny-IDS** tackles both problems without decrypting traffic or relying on the cloud.

Instead of reading payloads, Tiny-IDS runs a **two-stage pure-integer C engine** directly on the router. A fast **Stage 1 decision-tree gate** clears routine traffic and catches obvious floods and scans in microseconds. Only ambiguous connections reach **Stage 2**, a compact **INT8 1D-CNN** that examines the raw sequence of packet sizes and timing from the first 20–30 packets—plus unencrypted TLS handshake metadata—using **full-to-early privileged knowledge distillation** from a larger full-flow teacher model trained offline. A lightweight **benign-manifold anomaly score** flags unfamiliar attacks that the classifier was never trained on. The target is a combined detector **under 500 KB** in flash that uses **under 16 MB of RAM**, decides in **under 0.5 ms on average** (and **under 5 ms worst-case** in Stage 2), and runs on real router-class hardware with zero floating-point math.

---

## 2. The Problem

- **Encryption hides packet payloads.** Modern traffic uses TLS 1.3, QUIC, and DNS-over-HTTPS (DoH). Traditional deep packet inspection (DPI) cannot inspect encrypted content, while TLS interception adds latency, breaks certificate pinning, and creates serious privacy risks.
- **Consumer routers have severe hardware limits.** Typical OpenWrt-class routers—such as MediaTek MT7621 devices—provide a dual-core MIPS32 CPU at 880 MHz, **no hardware floating-point unit (FPU)**, 128 MB of RAM, and 16–32 MB of flash storage. They cannot run Python, PyTorch, GPUs, or software-emulated FP32 neural networks at line rate, and unbounded flow tables can be crashed (OOM) by spoofed floods.
- **Standard IDS designs fall short on edge constraints.** Heavy cloud/GPU models add cost and privacy exposure. Conversely, naive early-packet classifiers lose full-connection context, purely supervised models often misclassify unseen attack families as benign, and evaluating only on accuracy hides operationally fatal false positive rates (FPR).
- **Result:** The network edge—where botnet command-and-control (C2), encrypted tunnels, DDoS floods, and scans first appear—remains the least protected layer.

---

## 3. The Proposed Solution

Tiny-IDS replaces a single monolithic classifier with a modular, bounded-memory, **pure-integer C99 cascade** paired with **full-to-early privileged distillation**:

1. **Unified C `libpcap` header-only extractor.** Captures only the first **64–96 bytes** of each packet (IP/TCP/UDP headers plus unencrypted TLS `ClientHello` metadata such as cipher-suite count, extension count, and SNI length/entropy when present). Payloads are discarded immediately. State is stored in a **fixed-size bounded LRU flow table (≤4,096 flows, <1 MB RAM)** plus **5-second per-source-IP sliding counters** (unique destination ports/IPs, SYN rate) so 1–3 packet scans and spoofed floods are caught without exhausting memory. A **dual trigger** fires classification when a flow reaches $K = 20\text{–}30$ packets *or* hits a 2–5 s idle/active timeout. The **exact same C binary** runs offline on PCAP files to build training data and live on OpenWrt, eliminating train–serve skew.
2. **Stage 1 — Ultra-fast integer tree gate (`<50 KB`, `<0.05 ms`).** A shallow, pure-integer Decision Tree / Random Forest compiled to C via `emlearn` evaluates compact flow and 5-second host counters. It immediately fast-passes **~85–95% of routine benign traffic** and catches obvious volumetric floods and port scans, cutting average router CPU load by 5–10× and minimizing packet drops.
3. **Stage 2 — Full-to-Early Privileged Distilled Raw-Sequence 1D-CNN (`~200–350 KB`, pure INT8 C).** Ambiguous flows enter a tiny depthwise-separable 1D-CNN that consumes the **raw `2 × K` INT8 sequence matrix** of `(signed_packet_length, quantized_log_IAT)`—just **40–60 bytes per flow**—concatenated with compact TLS `ClientHello` and TCP-flag context. Offline, a high-capacity **Teacher** (1D-CNN or Transformer) trains on **full completed flows** (≤200+ packets). Through **privileged knowledge distillation**, the Teacher transfers future-flow representations (softened logits and penultimate embedding alignment) into the early-packet Student. The Student is finalized with **INT8 quantization-aware training (QAT)** and exported to pure integer C99 (`TinyMaix` or custom fixed-point kernels) with zero runtime FP32 math.
4. **Benign-manifold anomaly head for unseen attacks.** Alongside the supervised attack classifier, Stage 2 stores compact fixed-point **benign cluster centroids** in its penultimate embedding space. At inference, it computes an integer Euclidean/Manhattan distance from the nearest benign centroid. Known attacks trigger the supervised head; novel/zero-day attack families trigger the anomaly threshold even when classifier logits look uncertain.
5. **Lightweight on-router explainability and alerting.** Heavy post-hoc explainers (SHAP/LIME) are infeasible on MIPS routers. Instead, **Stage 1** logs the exact triggered decision-tree rule (e.g., `dst_ports_5s > 40 AND syn_ratio > 0.8`), while **Stage 2** reports the top 2–3 anomalous signals—burst size, log-IAT timing, or TLS metadata—with the largest integer deviation from benign reference baselines. Automatic firewall blocking (`nftables`/`iptables`) is governed by the adaptive escalation policy below.

### Adaptive Swarm Escalation Policy (3-Tier State Machine)

To handle fast AI-era coordinated bot swarms without causing false remote-access lockouts (e.g., late-night RDP/VPN), `src/policy/` implements three states backed by auto-expiring `nftables` timeout sets and trusted-interface safeguards (`wg0` / allowlisted LAN management):

1. **Tier 1 — Alert-First (Default):** Isolated or low-confidence detections log structured alerts and notify the operator only; no packet drops.
2. **Tier 2 — Unacknowledged Repeat Escalation:** Repeated high-confidence hits from a source IP that remain unacknowledged after a configurable grace window automatically trigger a temporary rate-limit or auto-expiring block (`15–30 min` timeout).
3. **Tier 3 — Multi-Source Swarm Surge Auto-Block:** When aggregate sliding-window swarm counters (unique attacking sources, simultaneous port-probe fan-out, or SYN/UDP surge rate) cross a high-severity threshold, Tiny-IDS bypasses the grace window and immediately inserts offending source IPs into an auto-expiring `nftables` block set to protect gateway availability.

![Tiny-IDS Technical Architecture](architecture_technical.svg)

---

## 4. What Makes It Different

| Dimension | Common Approach | Tiny-IDS |
| :--- | :--- | :--- |
| **Traffic visibility** | Deep packet inspection (fails on encryption) or heavy handcrafted stats | Payload-agnostic raw `(signed_size, log_IAT)` sequence + unencrypted TLS `ClientHello` metadata |
| **Execution model** | Single-stage FP32 NN on every flow; needs GPU, Python, or cloud | Two-stage pure-integer C99 cascade on-router; bounded LRU flow table (`≤4,096` flows) |
| **Role of distillation** | Shrinks a model using the exact same tabular input features | **Full-to-Early Privileged KD:** full-flow teacher transfers future-flow knowledge to an early-packet student |
| **Unseen-attack handling** | Closed-set supervised softmax only | Supervised classifier **+** benign-centroid distance (OOD) anomaly head |
| **Baselines & fairness** | Compares only against other neural networks | Benchmarks against pure-integer **C-compiled tree baselines (`emlearn`)** and non-distilled students |
| **Evaluation rigour** | Reports offline accuracy only | Reports **FPR-constrained recall**, PR-AUC, macro-F1, plus flash/RAM/CPU/latency/drop rate on real MT7621 |

---

## 5. Objectives

1. **Detection quality with low false alarms:** Achieve early-detection macro-F1 within **2 percentage points** of the full-flow teacher while maintaining **FPR ≤ 0.5%** across mixed encrypted and IoT/network datasets.
2. **Strict edge-hardware budget:** Compress the complete two-stage C99 engine to **<500 KB flash** and **<16 MB peak RAM**, achieving **<0.5 ms average latency/flow** (**<5 ms worst-case** in Stage 2) with **zero runtime FP32 arithmetic**.
3. **Unseen-attack and cross-dataset generalization:** Demonstrate **≥75% recall at ≤1% FPR** (and clear PR-AUC improvement over a supervised-only baseline) on held-out attack families via benign-centroid scoring, plus documented cross-dataset transfer performance.
4. **Real hardware validation:** Deploy and benchmark the engine on an **OpenWrt MT7621 router** under `tcpreplay` at 10 / 50 / 100 Mbps, backed by a reproducible **128 MB Docker** benchmark harness.

---

## 6. Methodology

| Stage | Description | Primary Output |
| :--- | :--- | :--- |
| **1. Datasets & Anti-Leakage** | Combine encrypted/covert traffic (**USTC-TFC2016**, **CIRA-CIC-DoHBrw-2020** / **CTU-13** TLS flows) with modern IoT/network attacks (**CIC-IoT-2023** stratified PCAP subset, **Edge-IIoTset**). Strip lab-identifying fields (IPs, MACs, TTLs, ephemeral source ports, raw timestamps); use **host/capture-grouped and temporal splits**. | Clean, leakage-resistant PCAP splits |
| **2. Unified C Extractor** | Write the header-only `libpcap` extractor once in C99 (bounded LRU table, 5 s host counters, TLS `ClientHello` parser, dual trigger, `2×K` sequence encoder). Run offline on PCAPs to export fixed-point datasets matching live router output bit-for-bit. | Extractor binary + training matrices |
| **3. Stage 1 & Tree Baselines** | Train Decision Tree / Random Forest / LightGBM baselines on compact flow + host counters. Export Stage 1 integer gate to C via `emlearn`. Tune threshold so 85–95% of routine benign flows fast-pass with high flood/scan recall. | `<50 KB` Stage 1 C gate + strong tree baselines |
| **4. Full-Flow Teacher** | Train a high-capacity FP32 **1D-CNN or Transformer** on full completed flows (≤200+ packets per flow) to establish the detection ceiling and produce soft probability targets and penultimate embeddings. | Full-flow teacher checkpoint |
| **5. Privileged KD Student + OOD** | Train a compact depthwise-separable **1D-CNN** on early `2×K` `(signed_size, log_IAT)` sequences + TLS/flag context using combined task loss, softened teacher logits, and embedding alignment. Fit compact benign centroids in penultimate space. Train an identical non-distilled student for ablation. | Early-packet student + benign centroids |
| **6. INT8 QAT → Pure C99** | Apply INT8 quantization-aware training (QAT) and export weights, scales, and centroid vectors to pure integer C99 (`TinyMaix` / fixed-point kernels). Verify numerical parity against PyTorch simulation. | `<500 KB` combined C99 engine |
| **7. Deployment & Benchmarking** | Cross-compile with OpenWrt SDK (`mipsel_24kc`) and deploy on an **MT7621 router** (128 MB RAM, 16–32 MB flash) plus a **128 MB Docker container**. Replay traffic with `tcpreplay` (10 / 50 / 100 Mbps) and run a spoofed SYN-flood stress test. | Live prototype + reproducible benchmark results |

> **Hardware Benchmarking Distinction:** The **128 MB Docker container** validates reproducibility and strict memory ceilings on any machine, whereas the **OpenWrt MT7621 router** measures authentic no-FPU MIPS32 CPU latency, Stage 1/2 timing, and real packet drop rates.

---

## 7. Evaluation Protocol

- **Detection quality (FPR-aware):** Macro-F1, precision, recall, **PR-AUC**, **False Positive Rate (FPR)**, and **Recall at fixed low FPR (≤0.1% and ≤0.5%)**—because even a 1% FPR causes severe alert fatigue on live networks.
- **Unseen attack families:** Leave-one-attack-family-out evaluation comparing the supervised classifier head alone against the **supervised + benign-manifold anomaly head**.
- **Cross-dataset transfer:** Train on one dataset (e.g., encrypted malware/DoH or IoT corpus) and evaluate on a separate capture environment to test robustness against lab-specific artifacts.
- **Systematic ablation matrix:**
  1. *Distillation gain:* Full→Early privileged KD student vs. identical student trained from scratch on early packets only.
  2. *Cascade benefit:* Stage 1 trees alone vs. Stage 2 CNN alone vs. Two-Stage Cascade (accuracy, FPR, CPU %, average latency, drop rate).
  3. *Input representation:* Raw `2×K (signed_size, log_IAT)` sequence student vs. handcrafted tabular summary student.
  4. *Quantization parity:* FP32 student vs. INT8 QAT pure-integer C99 on MT7621 (accuracy delta vs. speedup).
- **Edge systems efficiency:** Flash footprint (KB), peak RSS RAM (MB), CPU utilization (%), Stage 1 / Stage 2 / average latency (ms/flow), cascade skip rate (%), **packet drop rate at 10 / 50 / 100 Mbps**, and **bounded-memory stability** under spoofed SYN floods.

---

## 8. Deliverables

1. **Unified C99 `libpcap` extractor** with bounded LRU flow table, 5-second host counters, TLS `ClientHello` metadata parser, and `2×K` sequence encoder.
2. **Trained, compressed two-stage C99 detection engine** (`<500 KB` flash, pure integer math, benign centroids, and lightweight alert-reason output).
3. **Working OpenWrt MT7621 prototype** and a **reproducible 128 MB Docker benchmark harness** with `tcpreplay` scripts.
4. **Research paper** analyzing the full-to-early distillation gain, cascade efficiency, unseen-attack anomaly scoring, and accuracy-versus-efficiency trade-offs.
5. **Open-source repository** containing code, dataset-subsetting scripts, evaluation notebooks, and reproduction instructions.

---

## 9. Realistic Plan (2-Week Kickoff + 16-Week Roadmap)

| Phase | Timeline | Focus | Milestone / Output |
| :--- | :--- | :--- | :--- |
| **Phase 0** | **Next 2 Weeks** *(Kickoff)* | Finalize proposal, download initial stratified PCAP sample, build minimal C `libpcap` header-extractor + `2×K (signed_size, log_IAT)` sanity-check prototype | Submitted proposal + working early extractor proof-of-concept |
| **Phase 1** | Weeks 1–4 | Curate full stratified PCAP subsets, complete unified C99 `libpcap` extractor (LRU table, 5 s counters, TLS parser), enforce anti-leakage splits, train Stage 1 & tree baselines | Reproducible C data pipeline + tree baseline & Stage 1 gate scores |
| **Phase 2** | Weeks 5–8 | Train full-flow teacher (FP32), implement Full→Early privileged KD student (`2×K` sequence), fit benign centroids, INT8 QAT + C99 export | `<500 KB` pure-integer engine + offline ablation table |
| **Phase 3** | Weeks 9–12 | Cross-compile for OpenWrt (`mipsel_24kc`), integrate live capture + alert formatter, build 128 MB Docker harness | Working router prototype + Docker benchmark container |
| **Phase 4** | Weeks 13–16 | Run `tcpreplay` (10 / 50 / 100 Mbps), spoofed SYN-flood stress test, unseen-attack & cross-dataset tests, write paper & polish repo | Complete benchmark results, research paper draft, open-source release |

**Core scope vs. optional extensions:** The core scope covers **encrypted C2/DoH/malware flows, botnet, DDoS, and port-scan detection** using the two-stage C99 cascade described above. Automatic `nftables`/`iptables` blocking, QUIC-specific connection-ID tracking, and additional student backbones (e.g., tiny GRU/TCN) are clearly marked optional extensions if time allows.

---

## 10. Risks, Mitigations, and Ethics

| Risk | Mitigation |
| :--- | :--- |
| **Train–serve feature skew** | Single C99 `libpcap` binary generates both offline training data and live OpenWrt inputs—bit-exact parity. |
| **CIC-IoT-2023 raw PCAP size (~548 GB)** | Download and process a documented, stratified subset of PCAPs per attack family rather than full raw archives. |
| **Spoofed SYN-flood exhausting router RAM** | Hard-capped LRU flow table (`≤4,096` entries) plus fixed-memory 5-second host counters; stress-tested in Phase 4. |
| **MT7621 lacks hardware FPU (slow floats)** | True INT8 / fixed-point integer C99 arithmetic throughout (`emlearn` + `TinyMaix` integer kernels); zero runtime FP32. |
| **Packet drops with hardware flow offloading** | Document capture interface placement (e.g., bridge/WAN pre-offload), compare offload on/off, and report drop rates honestly. |
| **Router unavailability or bricking risk** | Develop and verify inside a 128 MB Docker / QEMU-MIPS environment first; flash only a spare test router for live demos. |
| **Dataset shortcut / lab leakage** | Strip IPs, MACs, TTLs, and raw timestamps; use host/capture-grouped splits and verify via cross-dataset evaluation. |

> **Privacy & Ethics:** All live home/lab tests will use **only self-generated or explicitly authorized traffic** inside an isolated test LAN. Packet payloads beyond the 64–96 byte header/ClientHello window are discarded immediately in memory and never logged or stored to disk.

---

## 11. Expected Impact

Small ISPs, schools, labs, offices, and homes gain practical, privacy-preserving intrusion detection at the network edge—requiring **no extra hardware, no cloud subscription, no TLS decryption, and no access to user content**—while providing an open, reproducible benchmark for real integer-only edge AI on low-cost routers.

---

## 12. Tools & Stack

- **ML & Experimentation:** Python, PyTorch, scikit-learn, LightGBM, Git
- **Edge Engine & Capture:** C99, `libpcap` / `tcpdump`, `emlearn`, `TinyMaix` (INT8 integer kernels)
- **Target & Benchmarking:** OpenWrt SDK (`mipsel_24kc`, MT7621), `tcpreplay`, Docker (128 MB memory limit), QEMU-MIPS

---

## 13. References

1. Hinton, G., Vinyals, O., & Dean, J. (2015). *Distilling the Knowledge in a Neural Network.* arXiv:1503.02531.
2. Lopez-Paz, D., Bottou, L., Schölkopf, B., & Vapnik, V. (2016). *Unifying Distillation and Privileged Information.* International Conference on Learning Representations (ICLR 2016).
3. Neto, E. C. P., Dadkhah, S., Ferreira, R., Zohourian, A., Lu, R., & Ghorbani, A. A. (2023). *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment.* Sensors, 23(13), 5941.
4. Ferrag, M. A., Friha, O., Hamouda, D., Maglaras, L., & Janicke, H. (2022). *Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications.* IEEE Access, 10, 40281–40306.
5. Wang, W., Zhu, M., Zeng, X., Ye, X., & Sheng, Y. (2017). *Malware Traffic Classification Using Convolutional Neural Network for Representation Learning.* International Conference on Information Networking (ICOIN 2017). *(USTC-TFC2016)*
6. MontazeriShatoori, M., Davidson, L., Kaur, G., & Habibi Lashkari, A. (2020). *Detection of DoH Tunnels using Time-series Classification of Encrypted Traffic.* IEEE DASC/PiCom/CBDCom/CyberSciTech 2020. *(CIRA-CIC-DoHBrw-2020)*
7. Mirsky, Y., Doitshman, T., Elovici, Y., & Shabtai, A. (2018). *Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection.* Network and Distributed System Security Symposium (NDSS 2018).
8. Lin, X., Xiong, G., Gou, G., Li, Z., Shi, J., & Yu, J. (2022). *ET-BERT: A Contextualized Datagram Representation with Pre-training Transformers for Encrypted Traffic Classification.* The ACM Web Conference (WWW 2022).

