"""Per-window extraction of the 45 CICIoMT2024-style features from raw packets.

The CICIoMT2024 CSVs were produced by the CIC feature extractor over fixed-size packet
windows.  This module re-implements the same 45 column names in the same order with
documented approximations, so that models trained on the public CSVs can score live or
replayed traffic.  Acceptance test AT1 (Appendix ฉ) compares this extractor against the
official CSV values (correlation >= 0.95 on the main features).
"""
from __future__ import annotations
import math, time
from collections import deque
import numpy as np

FEATURES = ["Header_Length", "Protocol Type", "Duration", "Rate", "Srate", "Drate",
            "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number", "ece_flag_number", "cwr_flag_number",
            "ack_count", "syn_count", "fin_count", "rst_count",
            "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IGMP", "IPv", "LLC",
            "Tot sum", "Min", "Max", "AVG", "Std", "Tot size", "IAT", "Number", "Magnitue", "Radius", "Covariance", "Variance", "Weight"]
PORTS = {"HTTP": {80, 8080}, "HTTPS": {443, 8443}, "DNS": {53}, "Telnet": {23}, "SMTP": {25, 587}, "SSH": {22}, "IRC": {6667, 6697}, "DHCP": {67, 68}}

class Packet:
    """Minimal protocol-agnostic view of a packet (filled by the scapy adapter below)."""
    __slots__ = ("ts", "size", "hdr_len", "proto", "ttl", "flags", "sport", "dport", "is_arp", "is_llc", "is_igmp", "is_icmp", "src", "dst")
    def __init__(self, **kw):
        for k in self.__slots__: setattr(self, k, kw.get(k))

def from_scapy(pkt) -> Packet | None:
    """Convert a scapy packet into Packet. Import scapy lazily so the module imports without it."""
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import ARP, Ether, LLC
    try: from scapy.layers.inet import IGMP  # noqa
    except Exception: IGMP = None
    p = Packet(ts=float(pkt.time), size=len(pkt), hdr_len=0, proto=0, ttl=0, flags=0, sport=None, dport=None, is_arp=False, is_llc=False, is_igmp=False, is_icmp=False, src=None, dst=None)
    if pkt.haslayer(ARP): p.is_arp = True; p.proto = 0; p.hdr_len = 28; return p
    if pkt.haslayer(LLC): p.is_llc = True
    if pkt.haslayer(IP):
        ip = pkt[IP]; p.ttl = int(ip.ttl); p.proto = int(ip.proto); p.hdr_len = int(ip.ihl) * 4; p.src, p.dst = ip.src, ip.dst
        if pkt.haslayer(TCP):
            t = pkt[TCP]; p.flags = int(t.flags); p.sport, p.dport = int(t.sport), int(t.dport); p.hdr_len += int(t.dataofs) * 4
        elif pkt.haslayer(UDP):
            u = pkt[UDP]; p.sport, p.dport = int(u.sport), int(u.dport); p.hdr_len += 8
        elif pkt.haslayer(ICMP): p.is_icmp = True; p.hdr_len += 8
        elif p.proto == 2: p.is_igmp = True
        return p
    return p if (p.is_llc or p.is_arp) else None

class WindowFeatureExtractor:
    """Accumulates packets and emits one 45-dim vector per window (time- or count-based)."""
    def __init__(self, window_seconds: float = 1.0, window_packets: int | None = 100, src_hint: str | None = None):
        self.ws, self.wp, self.src_hint = window_seconds, window_packets, src_hint; self.reset(); self.last_ts = None
    def reset(self):
        self.pk: list[Packet] = []; self.t0 = None
    def push(self, p: Packet):
        """Add a packet; returns a feature vector (np.ndarray, 45) when a window closes, else None."""
        if self.t0 is None: self.t0 = p.ts
        self.pk.append(p)
        if (self.wp and len(self.pk) >= self.wp) or (p.ts - self.t0 >= self.ws): return self.flush()
        return None
    def flush(self):
        if not self.pk: return None
        v = self.compute(self.pk); self.reset(); return v
    def compute(self, pk: list[Packet]) -> np.ndarray:
        n = len(pk); ts = np.array([p.ts for p in pk]); sizes = np.array([p.size for p in pk], dtype=float)
        dur = max(ts[-1] - ts[0], 1e-6)
        f = dict.fromkeys(FEATURES, 0.0)
        f["Header_Length"] = float(np.mean([p.hdr_len for p in pk]))
        f["Protocol Type"] = float(np.mean([p.proto for p in pk]))
        f["Duration"] = float(np.mean([p.ttl for p in pk]))                      # CIC uses TTL under this name
        f["Rate"] = n / dur
        out = [p for p in pk if self.src_hint and p.src == self.src_hint]; inc = [p for p in pk if self.src_hint and p.dst == self.src_hint]
        f["Srate"] = (len(out) / dur) if self.src_hint else f["Rate"]; f["Drate"] = (len(inc) / dur) if self.src_hint else 0.0
        tcp = [p for p in pk if p.proto == 6]
        bits = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "ece": 0x40, "cwr": 0x80}
        for k, b in bits.items():
            cnt = sum(1 for p in tcp if p.flags & b); f[f"{k}_flag_number"] = cnt / n           # fraction of packets with the flag
        for k in ["ack", "syn", "fin", "rst"]: f[f"{k}_count"] = float(sum(1 for p in tcp if p.flags & bits[k]))
        ports = [(p.sport, p.dport) for p in pk if p.sport is not None]
        for name, ps in PORTS.items(): f[name] = float(any(sp in ps or dp in ps for sp, dp in ports))
        f["TCP"] = float(any(p.proto == 6 for p in pk)); f["UDP"] = float(any(p.proto == 17 for p in pk)); f["ARP"] = float(any(p.is_arp for p in pk))
        f["ICMP"] = float(any(p.is_icmp for p in pk)); f["IGMP"] = float(any(p.is_igmp for p in pk)); f["LLC"] = float(any(p.is_llc for p in pk)); f["IPv"] = float(any(p.proto and not p.is_arp for p in pk))
        f["Tot sum"] = float(sizes.sum()); f["Min"] = float(sizes.min()); f["Max"] = float(sizes.max()); f["AVG"] = float(sizes.mean()); f["Std"] = float(sizes.std()); f["Tot size"] = float(sizes.mean())
        iat = np.diff(ts) if n > 1 else np.array([0.0]); f["IAT"] = float(iat.mean()); f["Number"] = float(n)
        f["Magnitue"] = float(math.sqrt(sizes.mean() + (np.mean([p.size for p in inc]) if inc else sizes.mean())))
        f["Radius"] = float(math.sqrt(sizes.var() + (np.var([p.size for p in inc]) if len(inc) > 1 else sizes.var())))
        f["Covariance"] = float(np.cov(sizes, ts)[0, 1]) if n > 1 else 0.0
        f["Variance"] = float(sizes.var() / (np.var([p.size for p in inc]) + 1e-6)) if len(inc) > 1 else 1.0
        f["Weight"] = float(max(len(out), 1) * max(len(inc), 1)) if self.src_hint else float(n)
        return np.array([f[k] for k in FEATURES], dtype=np.float32)
