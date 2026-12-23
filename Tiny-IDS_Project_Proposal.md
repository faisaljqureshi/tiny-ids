# Tiny-IDS: Project Proposal

**Lightweight edge intrusion detection against encrypted threats and AI-era bot swarms on a Raspberry Pi or OpenWrt gateway**

*Proposed by: Faisal Jabbar | Programme: BS Artificial Intelligence | Date: December 2026*

---

## 1. Summary in Plain Words

Most internet traffic is now encrypted (HTTPS/TLS 1.3 and similar protocols), so a network gateway cannot inspect what is inside a packet. At the same time, in the AI era, automated **bot swarms** can rapidly scan networks and probe multiple loopholes simultaneously—far faster than a human can react. **Tiny-IDS** addresses both challenges without decrypting traffic or relying on the cloud.

It watches only the *pattern* of traffic—packet sizes, timing, direction, and aggregate swarm activity—never packet contents and never time-of-day habits. Tiny-IDS runs as a tiny **under-500 KB** watcher on a **Raspberry Pi** (sharing the box with everyday services like Pi-hole DNS ad-blocking and VPN) or a **$30–$50 OpenWrt-capable router** placed on the LAN side of an ISP fiber ONU. A fast Stage 1 filter clears routine connections and flags coordinated floods and scans immediately, while unclear connections pass to a small early-packet AI model taught offline by a larger full-flow model (*full-to-early distillation*). It **alerts the user first by default**, and **automatically escalates to temporary timed blocking** if the user cannot respond or if a bot swarm surge becomes too large.

---

## 2. The Problem

- **Encryption hides packet contents.** Traditional deep packet inspection cannot see inside HTTPS/TLS 1.3 traffic, and decrypting it slows the network and raises privacy concerns.
- **Locked ISP ONUs and ultra-budget routers cannot run custom AI.** ISP fiber ONUs and 4–8 MB budget routers use closed firmware or lack memory for custom detection software. Even realistic low-cost Linux edge boxes (like a Raspberry Pi already running Pi-hole and VPN) and OpenWrt routers cannot afford heavy Python or GPU-style models.
- **AI-era bot swarms & response trade-offs.** Automated bot swarms probe ports, credentials, and loopholes simultaneously faster than manual response. Yet blind single-alert permanent blocking causes accidental lockouts (such as RDP or VPN), while passive alerts alone leave networks exposed when nobody is watching.
- **Result:** The home and small-office edge—where bot swarms, encrypted malware, DDoS floods, and coordinated scans first hit—remains poorly protected.

---

## 3. The Proposed Solution

1. **Capture headers only.** Record just the first ~64–96 bytes of each packet (basic IP/TCP/UDP headers and non-encrypted handshake hints when available). Payloads are discarded immediately to protect privacy and save memory. It uses **no wall-clock time-of-day features** (so legitimate late-night access looks identical to daytime access), while lightweight per-host and aggregate **swarm-activity counters** and short timeouts capture fast probes and scans.
2. **Stage 1 — Fast filter.** A very small decision-tree filter checks routine flow statistics and clears most normal traffic right away, while immediately flagging obvious floods and coordinated scans. This keeps CPU usage low alongside services like Pi-hole and VPN.
3. **Stage 2 — Train big, deploy small (full-to-early distillation).** Only unclear connections reach a compact neural network that looks at the **raw sequence of packet sizes and inter-arrival times** from the first 20–30 packets. Offline, a larger *teacher* model learns from complete connections and teaches this smaller *student* model to recognize those patterns early. A lightweight **anomaly check** compares each flow against normal patterns to help spot unfamiliar attacks.
4. **Compress to plain C.** Export the trained models as compact integer C code so the watcher runs cleanly with **no Python or PyTorch** overhead on either a Raspberry Pi or an OpenWrt-capable router.
5. **Adaptive escalation — alert first, auto-block under large swarms.** Tiny-IDS uses a safe **three-tier response policy**:
   - *Tier 1 — Alert first (default):* Isolated or low-confidence detections notify the user with a short reason (e.g., burst rate, timing, or scan rule).
   - *Tier 2 — Unacknowledged repeat escalation:* If repeated high-confidence attacks persist and the user does not respond within a grace window, apply a temporary auto-expiring rate-limit or block (15–30 min, with trusted VPN/LAN safeguards).
   - *Tier 3 — Swarm-threshold auto-defense:* If a large coordinated bot swarm or flood surge crosses a high-severity threshold, Tiny-IDS automatically triggers temporary blocking immediately to protect the network.

![Tiny-IDS Architecture](architecture.svg)

---

## 4. What Makes It Different

| Common Approach | Tiny-IDS |
| :--- | :--- |
| Inspects packet contents (fails on encryption) | Uses packet sizes, timing, and header patterns only—works on encrypted traffic |
| Needs a dedicated GPU, cloud server, or locked router flashing | Under-500 KB watcher running on a **Raspberry Pi** (with Pi-hole/VPN) or **OpenWrt router** behind any ISP ONU |
| Standard shrinking on the same summary stats | Full-to-early distillation from complete flows to early packets, compared fairly against tree baselines |
| Blind permanent blocking or passive-only alerts | **Adaptive escalation:** alert-first by default; auto-expiring timed blocks if unacknowledged or under a large bot swarm |
| Evaluated on accuracy alone | Also measures **false-positive rate**, RAM, CPU, latency, and dropped packets on real hardware |

---

## 5. Objectives

1. Reach detection accuracy close to a large full-flow model on encrypted and IoT traffic while keeping the **false-positive rate low**.
2. Compress the combined detector to **under 500 KB** with typical inference **under 5 ms per flow** in plain C.
3. Evaluate how well it handles **unseen attack families**, **coordinated bot swarms**, and cross-dataset transfer.
4. Demonstrate it running on a **Raspberry Pi edge gateway** (and/or **OpenWrt-capable router**) alongside a reproducible **128 MB Docker** benchmark.

---

## 6. Methodology

| Stage | What Is Done | Output |
| :--- | :--- | :--- |
| **Data** | Use **USTC-TFC2016** (encrypted traffic) plus **CIC-IoT-2023** (subset) and **Edge-IIoTset** (IoT/network attacks). Rebuild inputs from raw packet captures with the same extractor used live. | Clean, consistent dataset |
| **Fast Filter & Baselines** | Train simple tree models (e.g., Decision Tree / Random Forest) as the Stage 1 filter and as honest baselines for comparison. | Small Stage 1 filter + baselines |
| **Teacher Model** | Train a high-capacity neural network offline on complete flows to establish the accuracy ceiling. | Accuracy ceiling & soft targets |
| **Student & Anomaly Check** | Distill the teacher into a compact early-packet student using packet-size and timing sequences, plus a simple anomaly check. Also train an identical student *without* distillation to test the benefit. | Compact early-packet model |
| **Compression** | Quantize to compact integer math and export to plain C with no Python runtime. | Under-500 KB C engine |
| **Deployment & Testing** | Deploy on a Raspberry Pi gateway (alongside Pi-hole/VPN) with an OpenWrt-compatible C build and a 128 MB Docker test harness. Replay traffic with `tcpreplay` to measure speed and drops. | Working prototype & benchmarks |

---

## 7. Evaluation

- **Detection quality:** Accuracy, precision, recall, macro-F1, and **false-positive rate (FPR)** compared against the full-flow teacher and tree baselines.
- **Unseen attacks & bot swarms:** Hold out selected attack families during training and evaluate multi-source **coordinated scan / swarm surge** scenarios—testing both detection and adaptive escalation behavior.
- **Cross-dataset test:** Train on one dataset and test on another to check that results are not tied to one lab setup.
- **Ablation study:** Compare distillation on vs. off and the two-stage cascade vs. a single stage to verify each piece helps.
- **Edge efficiency:** Model size (KB), peak RAM (MB), CPU usage (%), latency per flow (ms), and packet drop rate under replayed traffic.

---

## 8. Deliverables

1. A trained, compressed detection engine **under 500 KB** in plain C.
2. A working **Raspberry Pi edge-gateway prototype** (OpenWrt-compatible C build) and a reproducible **128 MB Docker** benchmark.
3. A **research paper** analyzing the accuracy-versus-efficiency trade-off and adaptive swarm-response behavior.
4. An **open-source repository** with code, three-tier alert/escalation policy config, and reproduction instructions.

---

## 9. Realistic Plan

| Phase | Timeline | Focus | Result |
| :--- | :--- | :--- | :--- |
| **Phase 0** | **Next 2 Weeks** *(Kickoff)* | Finalize proposal, grab an initial sample of packet captures, and build a small header-only extractor prototype | Approved proposal + early proof-of-concept |
| **Phase 1** | Weeks 1–4 | Prepare datasets, complete shared extractor (incl. swarm counters), train Stage 1 filter & tree baselines | Reproducible data pipeline & baseline scores |
| **Phase 2** | Weeks 5–8 | Train full-flow teacher, distilled early-packet student, anomaly check, and C compression | Under-500 KB model & offline comparisons |
| **Phase 3** | Weeks 9–12 | Deploy on Raspberry Pi gateway (with OpenWrt build + 128 MB Docker test) and 3-tier adaptive escalation policy | Running prototype |
| **Phase 4** | Weeks 13–16 | Traffic-replay & multi-source swarm benchmarks, unseen-attack & cross-dataset tests, paper & repo write-up | Benchmark results, paper draft & open repo |

The **core scope** covers encrypted malware/C2, botnet/bot-swarm probing, DDoS, and port-scan detection with alert-first and adaptive timed-block policies. Advanced notification integrations and extra model architectures are optional extensions if time allows.

---

## 10. Risks and How They Are Handled

| Risk | Mitigation |
| :--- | :--- |
| **Locked ISP ONUs & ultra-budget routers cannot run custom code** | Deploy on a Raspberry Pi or $30–$50 OpenWrt-capable router on the LAN side of the ISP ONU; validate tight memory via 128 MB Docker |
| **Balancing accidental lockouts against fast bot swarms** | 3-tier adaptive escalation: alert-first on isolated events, timed blocks if unacknowledged on repeats, immediate temporary auto-blocking only on large swarm surges (no time-of-day profiling; VPN/LAN safeguards) |
| **Training and live inputs do not match** | Build one lightweight extractor in C and reuse it for both offline training data and live capture |
| **Resource limits alongside Pi-hole / VPN or on tight routers** | Use a fixed memory cap, clear routine traffic in Stage 1, and run pure integer C with no Python runtime |
| **Lab datasets may not match real traffic** | Run cross-dataset tests and a small authorized test on a home/lab network |

> **Privacy & Ethics:** Any live tests will use only self-generated or authorized traffic on a test network; payloads are discarded immediately and never saved.

---

## 11. Expected Impact

Small ISPs, schools, offices, and homes could add lightweight protection against encrypted threats and fast **AI-era bot swarms** directly onto a **Raspberry Pi gateway** (alongside Pi-hole/VPN) or **OpenWrt router**—with **no cloud service, no ISP firmware changes, and no access to user content**.

---

## 12. Tools

Python, PyTorch, scikit-learn, C, `libpcap`, `tcpreplay`, Raspberry Pi OS / OpenWrt, Docker, `nftables`, Git.

---

## 13. References

1. Hinton, G., Vinyals, O., & Dean, J. (2015). *Distilling the Knowledge in a Neural Network.* arXiv:1503.02531.
2. Lopez-Paz, D., Bottou, L., Schölkopf, B., & Vapnik, V. (2016). *Unifying Distillation and Privileged Information.* ICLR 2016.
3. Neto, E. C. P., et al. (2023). *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment.* Sensors, 23(13), 5941.
4. Ferrag, M. A., et al. (2022). *Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications.* IEEE Access, 10, 40281–40306.
5. Wang, W., et al. (2017). *Malware Traffic Classification Using Convolutional Neural Network for Representation Learning.* ICOIN 2017. *(USTC-TFC2016)*
6. Mirsky, Y., et al. (2018). *Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection.* NDSS 2018.
