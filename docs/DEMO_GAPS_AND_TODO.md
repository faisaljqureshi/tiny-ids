# Tiny-IDS Demo Shortcuts, Known Gaps & Production Completion Checklist

> **Purpose:** This document records every shortcut, simplification, and skipped component used to build the **working same-day demo** (`tests/gen_synthetic_pcap.py` + `run_demo.py`). When building the final production system, **every item below must be resolved** so zero flaws, gaps, bugs, or security holes remain.

---

## 1. Environment & Language Gap (Python Demo vs. Pure C99 Engine)

| Area | Demo Shortcut | Production Requirement | Target Location |
| :--- | :--- | :--- | :--- |
| **Runtime Language** | Python 3.14 + NumPy + scikit-learn (Windows host had no `gcc`/`clang`/`cl` or `torch`). | Pure **C99** engine (`tinyids` binary) with **zero runtime FP32 arithmetic** and zero Python dependencies on the router. | `src/` |
| **Memory Budget** | Python interpreter uses ~30–60 MB RAM. | Combined binary + model **< 500 KB flash** and **< 16 MB peak RSS RAM** (validated in 128 MB Docker + MT7621). | `deploy/docker/`, `deploy/openwrt/` |

---

## 2. Extractor Shortcuts & Gaps (`src/extractor/`)

1. **Offline-only PCAP reading:** `run_demo.py` reads static `.pcap` files.
   - **Fix:** Implement unified C99 extractor with both offline `.pcap` mode and live **`libpcap` capture (`snaplen=96`, promiscuous mode)** sharing the exact same flow-processing core to guarantee bit-exact train–serve parity.
2. **Protocol coverage:** Demo only parses Ethernet (`0x0800`) + IPv4 + TCP/UDP + basic TLS `ClientHello`.
   - **Fix:** Add VLAN (`802.1Q`), PPPoE, IPv6, and QUIC initial-packet metadata handling; handle malformed/truncated packets and IP options safely without buffer over-reads.
3. **Data structures:** Demo uses Python `OrderedDict` and `deque` for LRU and 5-second windows.
   - **Fix:** Implement fixed-size C99 hash table + doubly-linked-list LRU (**`<= 4,096` flows, `< 1 MB` RAM**) and fixed-memory circular buffers for 5s per-source and aggregate swarm counters.
4. **Runtime `log10`:** Demo calls `math.log10()` per packet.
   - **Fix:** Replace with a precomputed **integer lookup table (LUT)** or bit-scan (`__builtin_clz`) in C99 so zero floating-point math executes at runtime.
5. **Timeout flushing:** Demo flushes remaining flows at EOF.
   - **Fix:** Enforce active/idle timeouts (`2–5 s`) continuously during the live packet loop (e.g., periodic sweep or lazy expiry) so slow/stalled flows are classified promptly.

---

## 3. Dataset & Anti-Leakage Gaps (`ml/preprocess/`)

1. **Synthetic data only:** Demo trains and evaluates on `tests/gen_synthetic_pcap.py` (7 synthetic captures).
   - **Fix:** Download stratified PCAP subsets from **USTC-TFC2016**, **CIC-IoT-2023**, **Edge-IIoTset**, and **CIRA-CIC-DoHBrw-2020** into `data/raw/`.
2. **Anti-leakage splits:** Demo has no host/capture-grouped split logic.
   - **Fix:** Build `ml/preprocess/` split scripts grouped by host/capture/time, stripping IPs, MACs, TTLs, ephemeral source ports, and wall-clock timestamps, and verify with cross-dataset evaluation.

---

## 4. Stage 1 Gate Shortcuts (`src/stage1/`)

1. **Runtime sklearn tree:** Demo fits `DecisionTreeClassifier(max_depth=3)` in Python at startup.
   - **Fix:** Train Decision Tree / Random Forest / LightGBM baselines offline, tune thresholds for **85–95% routine benign fast-pass** with **FPR <= 0.5%**, and export pure integer C99 code via **`emlearn`** to `src/stage1/` (`< 50 KB`, `< 0.05 ms`).

---

## 5. Stage 2 ML & Quantization Shortcuts (`ml/teacher/`, `ml/student/`, `src/stage2/`)

1. **No Teacher-to-Student KD:** `torch` was missing on the demo machine, so Stage 2 uses a fixed random-projection `int8` 1D-Conv bank + `LogisticRegression` linear head trained directly on early packets.
   - **Fix:** Train full-flow **Teacher** (FP32 PyTorch 1D-CNN or Transformer on `<= 200+` packets/flow) in `ml/teacher/`.
   - **Fix:** Train **Early-Packet Student** (`2x20` to `2x30` depthwise-separable 1D-CNN + TLS/flag context) with **Full-to-Early Privileged Knowledge Distillation** (softened logits + penultimate embedding alignment) in `ml/student/`.
   - **Fix:** Train an identical non-distilled Student for the ablation table.
2. **Single benign centroid:** Demo uses a single mean vector + L1 distance threshold (`95th percentile * 1.35`).
   - **Fix:** Fit **multi-cluster benign centroids** (k-means in penultimate space) and calibrate the OOD threshold on a held-out validation set to achieve `>= 75%` unseen-attack recall at `<= 1% FPR`.
3. **Post-training head quantization only:** Demo quantizes only the linear head to `int8`.
   - **Fix:** Run full **INT8 Quantization-Aware Training (QAT)**, export all weights/scales/centroids to pure C99 (`TinyMaix` or custom INT8 kernels) in `src/stage2/`, and add **Python-vs-C bit-exact parity tests** in `tests/`.

---

## 6. Policy & Bug Findings from Demo Run (`src/policy/`)

1. **Simulated firewall:** Demo records blocks in memory (`policy.blocked_ips`) instead of applying real `nftables` rules.
   - **Fix:** Integrate `nftables` auto-expiring timeout sets (`15–30 min`) and configurable trusted-interface/IP allowlists (`wg0`, LAN gateway, admin hosts).
2. **Bug caught in Demo (`Tier 3` attribution):** In `run_demo.py`, `swarm_sources_5s` is a global counter; when a non-swarm flow (like `192.168.1.22` C2 beacon) is classified *while* `swarm_sources_5s >= 5`, Tier 3 can misattribute that IP to a swarm surge.
   - **Fix:** Tier 3 auto-block **must** check **both** the global swarm surge condition *and* that the specific source IP is actively contributing to the surge (e.g., `host_syn_5s` or `host_ports_5s` above per-host threshold) before auto-blocking.
3. **Directionality for internal victims vs. external attackers:** Demo tracks `initiator_ip`.
   - **Fix:** Policy must distinguish internal LAN hosts (alert/quarantine) from external WAN attackers (block) using interface/subnet awareness so a compromised or scanned LAN device does not trigger a broken NAT/gateway block.

---

## 7. Evaluation, Benchmarking & Deployment Gaps (`ml/eval/`, `deploy/`)

- [ ] `ml/eval/`: Implement FPR, Recall@FPR<=0.1%/0.5%, PR-AUC, macro-F1, leave-one-attack-family-out unseen test, cross-dataset transfer, and 4-part ablation table.
- [ ] `deploy/docker/`: Build 128 MB RAM-capped Docker benchmark container.
- [ ] `deploy/linux-gateway/` & `deploy/openwrt/`: Cross-compile for `mipsel_24kc` (MT7621), run `tcpreplay` at 10 / 50 / 100 Mbps, run spoofed SYN-flood OOM stress test, and add systemd/procd service scripts.
---

## 8. Status After Full-Structure Implementation (`feat/working-demo`)

### Implemented & Ready (Code/Configs Written)
- **Pure C99 Engine (`src/`):** `src/extractor/tinyids_extractor.{h,c}`, `src/stage1/stage1_gate.{h,c}`, `src/stage2/stage2_cnn.{h,c}`, `src/policy/policy.{h,c}`, `src/main.c`, and `Makefile` (supports offline `.pcap` + `#ifdef USE_LIBPCAP` live capture + `#ifdef USE_NFTABLES` auto-expiring blocks).
- **ML Pipeline (`ml/`):** `ml/preprocess/prepare_splits.py` (anti-leakage grouped splits), `ml/teacher/train_teacher.py` (PyTorch full-flow Teacher), `ml/student/train_student_kd.py` (Full-to-Early KD Student + benign centroid), `ml/eval/evaluate.py`.
- **Deployment (`deploy/`):** `deploy/docker/Dockerfile` & `run_benchmark.sh` (128 MB RAM cap), `deploy/linux-gateway/tinyids.service` & `nftables_tinyids.conf`, `deploy/openwrt/Makefile`.
- **Verification (`tests/`):** `tests/gen_synthetic_pcap.py` & `tests/test_pipeline.py` (all Python pipeline tests passing).

### Verified in 128 MB Docker MVP (`tinyids-bench` & `tinyids-mvp`)
- **Pure C99 Compilation:** `tinyids` compiled cleanly with `-std=c99 -O2 -Wall -Wextra -Werror` (`23.2 KB` offline, `23.6 KB` live `libpcap` + `nftables`).
- **Live Capture (`tcpreplay` -> `veth0` -> `libpcap`):** `1,673` packets replayed at `9.99 Mbps` (`23,633 pps`), `0` failed packets, `389` flows classified inside `128 MB` RAM cap.
- **Real Dataset Downloaded (`data/raw/USTC-TFC2016/`):** `Gmail.pcap`, `Outlook.pcap`, `Skype.pcap`, `Miuref.pcap`, `Tinba.pcap`, `Zeus.pcap` (~59.6 MB). `tinyids-bench` processed `Tinba.pcap` (`9,158` flows, `5,062` LRU evictions) within `128 MB` RAM.

### Remaining (PyTorch Training & Hardware Deployment)
1. Install PyTorch + `emlearn` (in Linux/WSL2/Docker/Colab) and run `ml/preprocess/prepare_splits.py` -> `ml/teacher/train_teacher.py` -> `ml/student/train_student_kd.py` on `data/raw/USTC-TFC2016/` (+ optional `CIC-IoT-2023` subset), then export trained INT8 weights/rules to `src/stage1/` and `src/stage2/` (replacing the current placeholder weights).
2. Add Python-vs-C bit-exact parity tests in `tests/`.
3. Optional: cross-compile for OpenWrt `mipsel_24kc` (`deploy/openwrt/`) or deploy on a physical Linux gateway (`deploy/linux-gateway/`).
