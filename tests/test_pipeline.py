"""Automated verification tests for Tiny-IDS Python prototype & synthetic PCAPs."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from run_demo import (
    AdaptiveSwarmPolicy,
    HeaderOnlyExtractor,
    PureInt8Stage2Model,
    stage1_features,
)


def test_extractor_bounds_and_lru() -> None:
    ext = HeaderOnlyExtractor(max_flows=4)
    samples = ROOT / "data" / "samples"
    flows = ext.process_pcap(samples / "normal_https.pcap")
    assert len(flows) > 0, "Expected flows from normal_https.pcap"
    assert ext.evictions > 0, "Expected LRU evictions when max_flows=4"
    for fe in flows:
        assert len(fe.sizes_int8) <= 20
        assert len(fe.iats_int8) <= 20
        assert all(-127 <= v <= 127 for v in fe.sizes_int8)
        assert all(0 <= v <= 127 for v in fe.iats_int8)


def test_stage2_ood_catches_unseen_tunnel() -> None:
    ext = HeaderOnlyExtractor()
    samples = ROOT / "data" / "samples"
    benign = ext.process_pcap(samples / "normal_https.pcap")
    c2 = ext.process_pcap(samples / "c2_beacon.pcap")
    unseen = ext.process_pcap(samples / "unseen_tunnel.pcap")

    model = PureInt8Stage2Model()
    model.fit(benign, c2)

    unseen_caught = sum(1 for fe in unseen if model.predict_int(fe)[0] != "BENIGN")
    assert unseen_caught == len(unseen), f"Expected all {len(unseen)} unseen flows caught, got {unseen_caught}"


def test_tier3_swarm_attribution_excludes_non_swarm_c2() -> None:
    ext = HeaderOnlyExtractor()
    samples = ROOT / "data" / "samples"
    mixed = ext.process_pcap(samples / "mixed_demo.pcap")
    policy = AdaptiveSwarmPolicy()

    for fe in mixed:
        if fe.initiator_ip == "192.168.1.22":
            action = policy.evaluate(fe, "KNOWN_ATTACK_C2", "Stage2-INT8", "c2_test")
            assert action != "TIER3_AUTOBLOCK", "C2 victim IP must not be Tier-3 swarm-blocked"


if __name__ == "__main__":
    test_extractor_bounds_and_lru()
    test_stage2_ood_catches_unseen_tunnel()
    test_tier3_swarm_attribution_excludes_non_swarm_c2()
    print("ALL PYTHON PIPELINE TESTS PASSED.")
