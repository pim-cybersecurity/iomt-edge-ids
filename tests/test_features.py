import numpy as np
from detector.features import WindowFeatureExtractor, Packet, FEATURES
def test_window_vector_shape_and_rate():
    fx = WindowFeatureExtractor(window_seconds=1.0, window_packets=10)
    v = None
    for i in range(10): v = fx.push(Packet(ts=i * 0.01, size=100 + i, hdr_len=40, proto=6, ttl=64, flags=0x02 if i % 2 else 0x10, sport=50000, dport=1883, is_arp=False, is_llc=False, is_igmp=False, is_icmp=False, src="a", dst="b"))
    assert v is not None and v.shape == (45,) and len(FEATURES) == 45
    assert abs(v[FEATURES.index("Rate")] - 10 / 0.09) < 1 and v[FEATURES.index("TCP")] == 1.0 and v[FEATURES.index("syn_count")] == 5
