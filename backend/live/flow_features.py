"""Build CIC-IDS2017 compatible flow features from live packets.

The trained models expect one row per *bidirectional flow* with the 77
CICFlowMeter features listed in ``FEATURE_COLUMNS``.  This module groups raw
packets into flows (using the 5-tuple plus the first packet's direction) and
computes those features when a flow is considered finished.

Live feature values are an approximation of CICFlowMeter output: a few bulk
statistics are not reconstructed (they are reported as 0) because they are not
meaningful for short live observations.  Everything else -- durations, packet
lengths, inter-arrival times, flag counts, windows, active/idle periods -- is
computed from the captured packets.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

import numpy as np


# Exact feature order used by the trained Random Forest / Isolation Forest
# artifacts (backend/model/artifacts/*_features.joblib).
FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

FEATURE_COLUMN_COUNT = len(FEATURE_COLUMNS)

# Well-known ports used for naming services in the UI / vulnerability view.
SERVICE_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP-Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def service_name(port: int | None) -> str:
    """Return a friendly service name for a port."""

    if port is None:
        return "unknown"

    return SERVICE_PORTS.get(int(port), f"port {int(port)}")


def preferred_service_port(src_port: int, dst_port: int) -> int:
    """Pick the endpoint port that most likely identifies the service.

    When capture starts mid-connection the first packet may be a server
    response, so the well-known port can be the *source* port.  Prefer the
    known / low port over an ephemeral one; fall back to the destination.
    """

    def known(port: int) -> bool:
        port = int(port)
        return port in SERVICE_PORTS or (0 < port < 1024)

    src_port = int(src_port)
    dst_port = int(dst_port)

    src_known = known(src_port)
    dst_known = known(dst_port)

    if dst_known and not src_known:
        return dst_port

    if src_known and not dst_known:
        return src_port

    candidates = [port for port in (src_port, dst_port) if port > 0]

    return min(candidates) if candidates else dst_port


@dataclass
class PacketInfo:
    """Lightweight packet representation passed from the capture layer."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    payload_len: int
    header_len: int
    tcp_header_len: int
    window: int
    flags: int


@dataclass
class _FlowState:
    key: tuple
    first_packet_src: str
    first_packet_dst: str
    first_packet_sport: int
    first_packet_dport: int
    protocol: str
    first_seen: float
    last_seen: float

    fwd_lengths: list = field(default_factory=list)
    bwd_lengths: list = field(default_factory=list)
    fwd_payloads: list = field(default_factory=list)
    bwd_payloads: list = field(default_factory=list)
    fwd_times: list = field(default_factory=list)
    bwd_times: list = field(default_factory=list)
    fwd_tcp_headers: list = field(default_factory=list)

    fwd_header_bytes: int = 0
    bwd_header_bytes: int = 0
    fwd_psh: bool = False
    bwd_psh: bool = False
    fwd_urg: bool = False
    bwd_urg: bool = False
    init_win_fwd: int | None = None
    init_win_bwd: int | None = None
    act_data_pkt_fwd: int = 0
    total_bytes: int = 0
    packet_count: int = 0
    dropped: int = 0
    flag_counts: dict = field(
        default_factory=lambda: {
            "FIN": 0,
            "SYN": 0,
            "RST": 0,
            "PSH": 0,
            "ACK": 0,
            "URG": 0,
            "CWE": 0,
            "ECE": 0,
        }
    )


def _canonical_key(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str,
) -> tuple:
    """Order-independent key so both directions map to the same flow."""

    first = (src_ip, int(src_port))
    second = (dst_ip, int(dst_port))

    if first <= second:
        return (src_ip, int(src_port), dst_ip, int(dst_port), protocol)

    return (dst_ip, int(dst_port), src_ip, int(src_port), protocol)


def _iat_stats(times: list) -> tuple[float, float, float, float]:
    """Return mean/std/max/min of inter-arrival times in microseconds."""

    values = np.asarray(times, dtype=float)

    if values.size < 2:
        return (0.0, 0.0, 0.0, 0.0)

    values.sort()
    diffs = np.diff(values) * 1_000_000.0

    return (
        float(np.mean(diffs)),
        float(np.std(diffs)),
        float(np.max(diffs)),
        float(np.min(diffs)),
    )


def _active_idle_stats(times: list, threshold: float = 5.0):
    """Split packet times into bursts to approximate active/idle periods.

    CICFlowMeter treats gaps of more than five seconds as idle time.  The
    resulting values are reported in microseconds.
    """

    values = np.asarray(times, dtype=float)

    if values.size == 0:
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    values.sort()

    active_durations: list[float] = []
    idle_durations: list[float] = []

    segment_start = values[0]
    previous = values[0]

    for current in values[1:]:
        if current - previous > threshold:
            active_durations.append(previous - segment_start)
            idle_durations.append(current - previous)
            segment_start = current
        previous = current

    active_durations.append(previous - segment_start)

    def _summary(sequence: list[float]):
        if not sequence:
            return (0.0, 0.0, 0.0, 0.0)

        array = np.asarray(sequence, dtype=float) * 1_000_000.0

        return (
            float(np.mean(array)),
            float(np.std(array)),
            float(np.max(array)),
            float(np.min(array)),
        )

    active = _summary(active_durations)
    idle = _summary(idle_durations)

    return (*active, *idle)


def _length_stats(values: list):
    if not values:
        return (0.0, 0.0, 0.0, 0.0)

    array = np.asarray(values, dtype=float)

    return (
        float(np.max(array)),
        float(np.min(array)),
        float(np.mean(array)),
        float(np.std(array)),
    )


def _direction(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    local_ips: set[str],
) -> str:
    """Classify the flow relative to the machine doing the monitoring."""

    if local_ips:
        src_local = src_ip in local_ips
        dst_local = dst_ip in local_ips

        if dst_local and not src_local:
            return "inbound"
        if src_local and not dst_local:
            return "outbound"
        if src_local and dst_local:
            return "internal"

        return "external"

    # Fall back to a port heuristic when local addresses are unknown
    # (for example while tailing a pcap captured on another host).
    if dst_port and (dst_port < 1024 or dst_port in SERVICE_PORTS):
        return "inbound"
    if src_port and (src_port < 1024 or src_port in SERVICE_PORTS):
        return "outbound"

    return "external"


class FlowTracker:
    """Aggregate packets into bidirectional flows and emit feature rows."""

    def __init__(
        self,
        idle_timeout: float = 10.0,
        active_timeout: float = 300.0,
        max_packets_per_flow: int = 20_000,
        max_flows: int = 50_000,
        local_ips: set[str] | None = None,
    ):
        self.idle_timeout = float(idle_timeout)
        self.active_timeout = float(active_timeout)
        self.max_packets_per_flow = int(max_packets_per_flow)
        self.max_flows = int(max_flows)
        self.local_ips = set(local_ips or set())

        self._flows: dict[tuple, _FlowState] = {}
        self._lock = threading.Lock()
        self.dropped_packets = 0
        self.flows_completed = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_packet(self, packet: PacketInfo) -> list[tuple[dict, dict]]:
        """Add one packet and return any flows that just completed."""

        completed: list[tuple[dict, dict]] = []
        key = _canonical_key(
            packet.src_ip,
            packet.src_port,
            packet.dst_ip,
            packet.dst_port,
            packet.protocol,
        )

        with self._lock:
            flow = self._flows.get(key)

            if flow is not None and (
                packet.ts - flow.last_seen > self.idle_timeout
                or packet.ts - flow.first_seen > self.active_timeout
            ):
                completed.append(self._finalize_locked(flow))
                self._flows.pop(key, None)
                flow = None

            if flow is None:
                if len(self._flows) >= self.max_flows:
                    self.dropped_packets += 1
                    return completed

                flow = _FlowState(
                    key=key,
                    first_packet_src=packet.src_ip,
                    first_packet_dst=packet.dst_ip,
                    first_packet_sport=int(packet.src_port),
                    first_packet_dport=int(packet.dst_port),
                    protocol=packet.protocol,
                    first_seen=packet.ts,
                    last_seen=packet.ts,
                )
                self._flows[key] = flow

            self._update_flow(flow, packet)

        return completed

    def flush_idle(self, now: float | None = None) -> list[tuple[dict, dict]]:
        """Close flows that have been idle for longer than the timeout."""

        now = time.time() if now is None else float(now)
        completed: list[tuple[dict, dict]] = []

        with self._lock:
            expired_keys = [
                key
                for key, flow in self._flows.items()
                if now - flow.last_seen > self.idle_timeout
                or now - flow.first_seen > self.active_timeout
            ]

            for key in expired_keys:
                flow = self._flows.pop(key)
                completed.append(self._finalize_locked(flow))

        return completed

    def flush_all(self) -> list[tuple[dict, dict]]:
        """Close every open flow (used when monitoring stops)."""

        completed: list[tuple[dict, dict]] = []

        with self._lock:
            for flow in self._flows.values():
                completed.append(self._finalize_locked(flow))
            self._flows.clear()

        return completed

    @property
    def open_flow_count(self) -> int:
        with self._lock:
            return len(self._flows)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _update_flow(self, flow: _FlowState, packet: PacketInfo) -> None:
        is_forward = (packet.src_ip, int(packet.src_port)) == (
            flow.first_packet_src,
            flow.first_packet_sport,
        )

        flow.last_seen = packet.ts
        flow.packet_count += 1
        flow.total_bytes += int(packet.length)

        flags = int(packet.flags)

        for name, bit in (
            ("FIN", 0x01),
            ("SYN", 0x02),
            ("RST", 0x04),
            ("PSH", 0x08),
            ("ACK", 0x10),
            ("URG", 0x20),
            ("ECE", 0x40),
            ("CWE", 0x80),
        ):
            if flags & bit:
                flow.flag_counts[name] += 1

        if is_forward:
            flow.fwd_psh = flow.fwd_psh or bool(flags & 0x08)
            flow.fwd_urg = flow.fwd_urg or bool(flags & 0x20)
            flow.fwd_header_bytes += int(packet.header_len)
            if flow.init_win_fwd is None:
                flow.init_win_fwd = int(packet.window)
            if packet.tcp_header_len:
                flow.fwd_tcp_headers.append(int(packet.tcp_header_len))
            if packet.payload_len > 0:
                flow.act_data_pkt_fwd += 1

            if flow.packet_count <= self.max_packets_per_flow:
                flow.fwd_lengths.append(int(packet.length))
                flow.fwd_payloads.append(int(packet.payload_len))
                flow.fwd_times.append(float(packet.ts))
            else:
                flow.dropped += 1
        else:
            flow.bwd_psh = flow.bwd_psh or bool(flags & 0x08)
            flow.bwd_urg = flow.bwd_urg or bool(flags & 0x20)
            flow.bwd_header_bytes += int(packet.header_len)
            if flow.init_win_bwd is None:
                flow.init_win_bwd = int(packet.window)

            if flow.packet_count <= self.max_packets_per_flow:
                flow.bwd_lengths.append(int(packet.length))
                flow.bwd_payloads.append(int(packet.payload_len))
                flow.bwd_times.append(float(packet.ts))
            else:
                flow.dropped += 1

    def _finalize_locked(self, flow: _FlowState) -> tuple[dict, dict]:
        self.flows_completed += 1
        features = self._compute_features(flow)
        meta = self._build_meta(flow)
        return features, meta

    def _compute_features(self, flow: _FlowState) -> dict:
        fwd_lengths = flow.fwd_lengths
        bwd_lengths = flow.bwd_lengths
        all_lengths = fwd_lengths + bwd_lengths

        fwd_count = len(fwd_lengths)
        bwd_count = len(bwd_lengths)
        total_count = fwd_count + bwd_count

        fwd_bytes = int(sum(fwd_lengths))
        bwd_bytes = int(sum(bwd_lengths))

        duration_s = max(flow.last_seen - flow.first_seen, 0.0)
        duration_us = duration_s * 1_000_000.0

        flow_iat = _iat_stats(flow.fwd_times + flow.bwd_times)
        fwd_iat = _iat_stats(flow.fwd_times)
        bwd_iat = _iat_stats(flow.bwd_times)
        active_idle = _active_idle_stats(flow.fwd_times + flow.bwd_times)

        fwd_len_stats = _length_stats(fwd_lengths)
        bwd_len_stats = _length_stats(bwd_lengths)
        all_len_stats = _length_stats(all_lengths)

        fwd_iat_total = 0.0
        if len(flow.fwd_times) >= 2:
            fwd_iat_total = (
                max(flow.fwd_times) - min(flow.fwd_times)
            ) * 1_000_000.0

        bwd_iat_total = 0.0
        if len(flow.bwd_times) >= 2:
            bwd_iat_total = (
                max(flow.bwd_times) - min(flow.bwd_times)
            ) * 1_000_000.0

        avg_fwd_payload = (
            float(np.mean(flow.fwd_payloads)) if flow.fwd_payloads else 0.0
        )
        avg_bwd_payload = (
            float(np.mean(flow.bwd_payloads)) if flow.bwd_payloads else 0.0
        )

        safe_duration = duration_s if duration_s > 0 else 0.0
        flow_bytes_per_s = (
            (fwd_bytes + bwd_bytes) / safe_duration
            if safe_duration > 0
            else 0.0
        )
        flow_packets_per_s = (
            total_count / safe_duration if safe_duration > 0 else 0.0
        )
        fwd_packets_per_s = (
            fwd_count / safe_duration if safe_duration > 0 else 0.0
        )
        bwd_packets_per_s = (
            bwd_count / safe_duration if safe_duration > 0 else 0.0
        )

        down_up_ratio = (
            bwd_count / fwd_count if fwd_count > 0 else 0.0
        )

        average_packet_size = (
            (fwd_bytes + bwd_bytes) / total_count if total_count > 0 else 0.0
        )

        min_seg_size_forward = (
            float(min(flow.fwd_tcp_headers)) if flow.fwd_tcp_headers else 0.0
        )

        values = {
            "Destination Port": int(flow.first_packet_dport),
            "Flow Duration": duration_us,
            "Total Fwd Packets": fwd_count,
            "Total Backward Packets": bwd_count,
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,
            "Fwd Packet Length Max": fwd_len_stats[0],
            "Fwd Packet Length Min": fwd_len_stats[1],
            "Fwd Packet Length Mean": fwd_len_stats[2],
            "Fwd Packet Length Std": fwd_len_stats[3],
            "Bwd Packet Length Max": bwd_len_stats[0],
            "Bwd Packet Length Min": bwd_len_stats[1],
            "Bwd Packet Length Mean": bwd_len_stats[2],
            "Bwd Packet Length Std": bwd_len_stats[3],
            "Flow Bytes/s": flow_bytes_per_s,
            "Flow Packets/s": flow_packets_per_s,
            "Flow IAT Mean": flow_iat[0],
            "Flow IAT Std": flow_iat[1],
            "Flow IAT Max": flow_iat[2],
            "Flow IAT Min": flow_iat[3],
            "Fwd IAT Total": fwd_iat_total,
            "Fwd IAT Mean": fwd_iat[0],
            "Fwd IAT Std": fwd_iat[1],
            "Fwd IAT Max": fwd_iat[2],
            "Fwd IAT Min": fwd_iat[3],
            "Bwd IAT Total": bwd_iat_total,
            "Bwd IAT Mean": bwd_iat[0],
            "Bwd IAT Std": bwd_iat[1],
            "Bwd IAT Max": bwd_iat[2],
            "Bwd IAT Min": bwd_iat[3],
            "Fwd PSH Flags": 1 if flow.fwd_psh else 0,
            "Bwd PSH Flags": 1 if flow.bwd_psh else 0,
            "Fwd URG Flags": 1 if flow.fwd_urg else 0,
            "Bwd URG Flags": 1 if flow.bwd_urg else 0,
            "Fwd Header Length": int(flow.fwd_header_bytes),
            "Bwd Header Length": int(flow.bwd_header_bytes),
            "Fwd Packets/s": fwd_packets_per_s,
            "Bwd Packets/s": bwd_packets_per_s,
            "Min Packet Length": all_len_stats[1],
            "Max Packet Length": all_len_stats[0],
            "Packet Length Mean": all_len_stats[2],
            "Packet Length Std": all_len_stats[3],
            "Packet Length Variance": all_len_stats[3] ** 2,
            "FIN Flag Count": flow.flag_counts["FIN"],
            "SYN Flag Count": flow.flag_counts["SYN"],
            "RST Flag Count": flow.flag_counts["RST"],
            "PSH Flag Count": flow.flag_counts["PSH"],
            "ACK Flag Count": flow.flag_counts["ACK"],
            "URG Flag Count": flow.flag_counts["URG"],
            "CWE Flag Count": flow.flag_counts["CWE"],
            "ECE Flag Count": flow.flag_counts["ECE"],
            "Down/Up Ratio": down_up_ratio,
            "Average Packet Size": average_packet_size,
            "Avg Fwd Segment Size": avg_fwd_payload,
            "Avg Bwd Segment Size": avg_bwd_payload,
            "Fwd Avg Bytes/Bulk": 0.0,
            "Fwd Avg Packets/Bulk": 0.0,
            "Fwd Avg Bulk Rate": 0.0,
            "Bwd Avg Bytes/Bulk": 0.0,
            "Bwd Avg Packets/Bulk": 0.0,
            "Bwd Avg Bulk Rate": 0.0,
            "Subflow Fwd Packets": fwd_count,
            "Subflow Fwd Bytes": fwd_bytes,
            "Subflow Bwd Packets": bwd_count,
            "Subflow Bwd Bytes": bwd_bytes,
            "Init_Win_bytes_forward": int(flow.init_win_fwd or 0),
            "Init_Win_bytes_backward": int(flow.init_win_bwd or 0),
            "act_data_pkt_fwd": int(flow.act_data_pkt_fwd),
            "min_seg_size_forward": min_seg_size_forward,
            "Active Mean": active_idle[0],
            "Active Std": active_idle[1],
            "Active Max": active_idle[2],
            "Active Min": active_idle[3],
            "Idle Mean": active_idle[4],
            "Idle Std": active_idle[5],
            "Idle Max": active_idle[6],
            "Idle Min": active_idle[7],
        }

        # Guarantee every model feature exists and no value is infinity.
        clean_values = {}
        for column in FEATURE_COLUMNS:
            value = values.get(column, 0.0)
            try:
                value = float(value)
            except (TypeError, ValueError):
                value = 0.0

            if not np.isfinite(value):
                value = 0.0

            clean_values[column] = value

        return clean_values

    def _build_meta(self, flow: _FlowState) -> dict:
        total_packets = int(flow.packet_count)
        src_port = int(flow.first_packet_sport)
        dst_port = int(flow.first_packet_dport)
        service_port = preferred_service_port(src_port, dst_port)

        return {
            "src_ip": flow.first_packet_src,
            "dst_ip": flow.first_packet_dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "service_port": service_port,
            "protocol": flow.protocol,
            "service": service_name(service_port),
            "direction": _direction(
                flow.first_packet_src,
                flow.first_packet_dst,
                src_port,
                dst_port,
                self.local_ips,
            ),
            "packets": int(total_packets),
            "bytes": int(flow.total_bytes),
            "duration": round(max(flow.last_seen - flow.first_seen, 0.0), 3),
            "first_seen": flow.first_seen,
            "last_seen": flow.last_seen,
        }
