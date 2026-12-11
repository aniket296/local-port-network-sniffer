"""Forensic CSV and JSON log exporters for connections, packets, and audit snapshots."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from src.models.network_models import (
    AnomalyAlert,
    CaptureStats,
    PacketRecord,
    SocketConnection,
)


def export_connections_csv(connections: list[SocketConnection], csv_path: str | Path) -> None:
    """Export active socket connections to a UTF-8-SIG CSV file."""
    target = Path(csv_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "PID",
                "Process",
                "Protocol",
                "Local_IP",
                "Local_Port",
                "Remote_IP",
                "Remote_Port",
                "Status",
                "External",
            ]
        )
        for conn in connections:
            writer.writerow(
                [
                    conn.pid,
                    conn.process_name,
                    conn.protocol.value,
                    conn.local_ip,
                    conn.local_port,
                    conn.remote_ip,
                    "" if conn.remote_port is None else conn.remote_port,
                    conn.status,
                    "YES" if conn.is_external else "NO",
                ]
            )


def export_packets_csv(packets: list[PacketRecord], csv_path: str | Path) -> None:
    """Export captured packet records to a UTF-8-SIG CSV file."""
    target = Path(csv_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "Packet_ID",
                "Timestamp",
                "Protocol",
                "Src_IP",
                "Src_Port",
                "Dst_IP",
                "Dst_Port",
                "Length_Bytes",
                "TTL",
                "Flags",
                "Info",
            ]
        )
        for pkt in packets:
            writer.writerow(
                [
                    pkt.packet_id,
                    pkt.timestamp,
                    pkt.protocol.value,
                    pkt.src_ip,
                    "" if pkt.src_port is None else pkt.src_port,
                    pkt.dst_ip,
                    "" if pkt.dst_port is None else pkt.dst_port,
                    pkt.length_bytes,
                    pkt.ttl,
                    pkt.tcp_flags,
                    pkt.info,
                ]
            )


def export_forensic_json(
    stats: CaptureStats,
    connections: list[SocketConnection],
    alerts: list[AnomalyAlert],
    json_path: str | Path,
) -> None:
    """Export a complete forensic audit snapshot as formatted JSON."""
    target = Path(json_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "application": "Local Port & Network Traffic Sniffer",
        "version": "1.0.0",
        "stats": stats.to_dict(),
        "connections": [conn.to_dict() for conn in connections],
        "alerts": [alert.to_dict() for alert in alerts],
    }
    with target.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
