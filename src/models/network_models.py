"""Strongly-typed domain models for packets, sockets, bandwidth, alerts, and stats."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class ProtocolType(str, Enum):
    """Supported network transport/control protocols."""

    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    OTHER = "OTHER"


class AlertSeverity(str, Enum):
    """Severity levels for network anomaly and socket leak alerts."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


@dataclass(slots=True)
class PacketRecord:
    """Decoded IPv4 packet metadata captured via raw sockets or demo simulator."""

    packet_id: int
    timestamp: str
    protocol: ProtocolType
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    length_bytes: int
    ttl: int
    tcp_flags: str = ""
    info: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize packet record to a JSON/CSV-friendly dictionary."""
        return {
            "packet_id": self.packet_id,
            "timestamp": self.timestamp,
            "protocol": self.protocol.value,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "length_bytes": self.length_bytes,
            "ttl": self.ttl,
            "tcp_flags": self.tcp_flags,
            "info": self.info,
        }


@dataclass(slots=True)
class SocketConnection:
    """Active local TCP/UDP socket endpoint mapped to a process ID."""

    pid: int
    process_name: str
    protocol: ProtocolType
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: Optional[int]
    status: str
    is_external: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize socket connection to a JSON/CSV-friendly dictionary."""
        return {
            "pid": self.pid,
            "process_name": self.process_name,
            "protocol": self.protocol.value,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "status": self.status,
            "is_external": self.is_external,
        }


@dataclass(slots=True)
class BandwidthSample:
    """Instantaneous rolling throughput sample in KB/s."""

    timestamp: str
    recv_kbps: float
    sent_kbps: float
    total_bytes_recv: int
    total_bytes_sent: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize bandwidth sample to a dictionary."""
        return {
            "timestamp": self.timestamp,
            "recv_kbps": round(self.recv_kbps, 2),
            "sent_kbps": round(self.sent_kbps, 2),
            "total_bytes_recv": self.total_bytes_recv,
            "total_bytes_sent": self.total_bytes_sent,
        }


@dataclass(slots=True)
class AnomalyAlert:
    """Detected socket leak, watched-port match, or external telemetry event."""

    alert_id: str
    timestamp: str
    severity: AlertSeverity
    rule_name: str
    pid: Optional[int]
    process_name: str
    summary: str
    details: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize anomaly alert to a JSON-friendly dictionary."""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "severity": self.severity.value,
            "rule_name": self.rule_name,
            "pid": self.pid,
            "process_name": self.process_name,
            "summary": self.summary,
            "details": self.details,
        }


@dataclass(slots=True)
class CaptureStats:
    """Aggregated real-time packet, socket, and alert counters."""

    total_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0
    packets_per_sec: float = 0.0
    active_sockets: int = 0
    close_wait_sockets: int = 0
    alert_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregated capture stats to a JSON-friendly dictionary."""
        return {
            "total_packets": self.total_packets,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "other_packets": self.other_packets,
            "packets_per_sec": round(self.packets_per_sec, 2),
            "active_sockets": self.active_sockets,
            "close_wait_sockets": self.close_wait_sockets,
            "alert_count": self.alert_count,
        }
