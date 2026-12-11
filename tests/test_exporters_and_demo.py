"""Unit tests for DemoTrafficSimulator and forensic CSV/JSON exporters."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from src.core.anomaly_detector import NetworkAnomalyDetector
from src.core.demo_traffic import DemoTrafficSimulator
from src.core.log_exporter import (
    export_connections_csv,
    export_forensic_json,
    export_packets_csv,
)
from src.models.network_models import CaptureStats


def test_demo_simulator_multi_tick_leak_and_telemetry_progression() -> None:
    sim = DemoTrafficSimulator(seed=101)
    detector = NetworkAnomalyDetector(
        close_wait_threshold=5,
        socket_growth_threshold=15,
        watched_ports={4444, 8081},
    )

    triggered_rules: set[str] = set()
    total_packets = 0
    for _ in range(6):
        conns, pkts, bw = sim.generate_tick()
        assert len(conns) >= 5
        assert len(pkts) >= 5
        assert bw.recv_kbps > 0.0
        assert bw.sent_kbps > 0.0
        total_packets += len(pkts)
        for alert in detector.evaluate(conns):
            triggered_rules.add(alert.rule_name)

    assert total_packets >= 30
    assert "CLOSE_WAIT_LEAK" in triggered_rules
    assert "WATCHED_PORT" in triggered_rules
    assert "EXTERNAL_TELEMETRY" in triggered_rules


def test_forensic_csv_and_json_exporters(tmp_path: Path) -> None:
    sim = DemoTrafficSimulator(seed=7)
    detector = NetworkAnomalyDetector(close_wait_threshold=2, watched_ports={4444})

    all_packets = []
    all_alerts = []
    latest_conns = []
    for _ in range(3):
        latest_conns, pkts, _bw = sim.generate_tick()
        all_packets.extend(pkts)
        all_alerts.extend(detector.evaluate(latest_conns))

    conn_csv = tmp_path / "connections.csv"
    pkt_csv = tmp_path / "packets.csv"
    audit_json = tmp_path / "forensic_audit.json"

    export_connections_csv(latest_conns, conn_csv)
    export_packets_csv(all_packets, pkt_csv)
    stats = CaptureStats(
        total_packets=len(all_packets),
        active_sockets=len(latest_conns),
        alert_count=len(all_alerts),
    )
    export_forensic_json(stats, latest_conns, all_alerts, audit_json)

    with conn_csv.open("r", encoding="utf-8-sig") as handle:
        conn_rows = list(csv.reader(handle))
    assert conn_rows[0] == [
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
    assert len(conn_rows) == len(latest_conns) + 1

    with pkt_csv.open("r", encoding="utf-8-sig") as handle:
        pkt_rows = list(csv.reader(handle))
    assert pkt_rows[0] == [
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
    assert len(pkt_rows) == len(all_packets) + 1

    audit_data = json.loads(audit_json.read_text(encoding="utf-8"))
    assert audit_data["application"] == "Local Port & Network Traffic Sniffer"
    assert audit_data["stats"]["total_packets"] == len(all_packets)
    assert len(audit_data["connections"]) == len(latest_conns)
    assert len(audit_data["alerts"]) == len(all_alerts)
