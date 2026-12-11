"""Full-stack End-to-End (E2E) GUI-to-sniffer workflow and regression tests."""

from __future__ import annotations

import csv
import json
import tkinter as tk
from pathlib import Path

from src.gui.app import NetworkSnifferApp
from src.models.network_models import BandwidthSample, ProtocolType, SocketConnection
from src.utils.config import AppConfig


def _make_fast_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        app_log_level="INFO",
        poll_interval_ms=5000,  # Large interval so tests drive ticks deterministically
        max_packet_buffer=500,
        close_wait_leak_threshold=5,
        socket_growth_spike_threshold=15,
        watched_ports={23, 445, 3389, 4444, 6667, 8081},
        state_dir=tmp_path,
        log_file=tmp_path / "test_app.log",
    )


def test_e2e_app_boot_and_clean_shutdown(tk_window: tk.Toplevel, tmp_path: Path) -> None:
    app = NetworkSnifferApp(tk_window, config=_make_fast_config(tmp_path))
    tk_window.update_idletasks()

    assert app.toolbar is not None
    assert app.kpi_strip is not None
    assert app.charts_panel is not None
    assert app.tables_panel is not None
    assert app.status_var.get()

    # Trigger WM_DELETE_WINDOW close handler cleanly
    app.on_close()
    assert app._is_capturing is False
    assert app._is_demo_mode is False
    assert app._poll_job_id is None
    assert app.raw_sniffer is None


def test_e2e_offline_demo_mode_full_pipeline(tk_window: tk.Toplevel, tmp_path: Path) -> None:
    app = NetworkSnifferApp(tk_window, config=_make_fast_config(tmp_path))
    try:
        tk_window.update_idletasks()

        # Toggle Offline Demo Mode ON (runs tick 1 automatically)
        app.toggle_demo_mode()
        assert app._is_demo_mode is True

        # Advance 5 more ticks (total 6 ticks -> triggers CLOSE_WAIT_LEAK & WATCHED_PORT)
        for _ in range(5):
            app._cancel_poll_loop()
            app._poll_tick()
        tk_window.update_idletasks()

        # Verify KPI strip has live non-zero values
        assert app.kpi_strip.download_card._value_lbl.cget("text") != "0.0 KB/s"
        assert app.kpi_strip.upload_card._value_lbl.cget("text") != "0.0 KB/s"
        assert app.stats.active_sockets >= 10
        assert app.stats.total_packets >= 30
        assert app.stats.alert_count >= 2

        # Verify charts populated with rolling samples and protocol counts
        assert len(app.charts_panel._recv_history) == 6
        assert sum(app.charts_panel._protocol_counts.values()) == app.stats.total_packets
        assert len(app.charts_panel.bw_canvas.find_all()) > 0
        assert len(app.charts_panel.proto_canvas.find_all()) > 0

        # Verify all 3 tables populated and key anomaly alerts triggered
        assert len(app.tables_panel.ports_tree.get_children()) == app.stats.active_sockets
        assert len(app.tables_panel.packets_tree.get_children()) == app.stats.total_packets
        alerts = app.tables_panel.get_alerts()
        rules = {a.rule_name for a in alerts}
        assert "CLOSE_WAIT_LEAK" in rules
        assert "WATCHED_PORT" in rules
        assert len(app.tables_panel.alerts_tree.get_children()) == len(alerts)

        # Toggle Demo Mode OFF
        app.toggle_demo_mode()
        assert app._is_demo_mode is False
    finally:
        app.on_close()


def test_e2e_live_capture_graceful_privilege_fallback(
    tk_window: tk.Toplevel,
    tmp_path: Path,
    monkeypatch,
) -> None:
    app = NetworkSnifferApp(tk_window, config=_make_fast_config(tmp_path))
    try:
        # Mock RawSocketSniffer.start() returning non-admin failure
        monkeypatch.setattr(
            "src.gui.app.RawSocketSniffer.start",
            lambda self: (False, "Requires Admin"),
        )
        # Mock PortAndBandwidthMonitor to return deterministic live snapshot
        sample_conns = [
            SocketConnection(
                pid=5555,
                process_name="uvicorn.exe",
                protocol=ProtocolType.TCP,
                local_ip="127.0.0.1",
                local_port=8080,
                remote_ip="",
                remote_port=None,
                status="LISTEN",
                is_external=False,
            )
        ]
        monkeypatch.setattr(app.port_monitor, "snapshot_connections", lambda: sample_conns)
        monkeypatch.setattr(
            app.port_monitor,
            "sample_bandwidth",
            lambda: BandwidthSample("12:00:00", 64.5, 12.2, 500_000, 120_000),
        )

        # Click Start Capture
        app.toggle_capture()
        tk_window.update_idletasks()

        assert app._is_capturing is True
        assert app.raw_sniffer is None
        assert "Requires Admin" in app.status_var.get()
        assert app.stats.active_sockets == 1
        assert len(app.tables_panel.ports_tree.get_children()) == 1
        assert app.kpi_strip.download_card._value_lbl.cget("text") == "64.5 KB/s"

        # Stop Capture cleanly
        app.toggle_capture()
        assert app._is_capturing is False
        assert "stopped" in app.status_var.get().lower()
    finally:
        app.on_close()


def test_e2e_forensic_exports_and_clear_logs(
    tk_window: tk.Toplevel,
    tmp_path: Path,
    monkeypatch,
) -> None:
    app = NetworkSnifferApp(tk_window, config=_make_fast_config(tmp_path))
    try:
        # Populate demo data across 6 ticks
        app.toggle_demo_mode()
        for _ in range(5):
            app._cancel_poll_loop()
            app._poll_tick()
        app.toggle_demo_mode()
        tk_window.update_idletasks()

        expected_conns = len(app.tables_panel.get_connections())
        expected_pkts = len(app.tables_panel.get_packets())
        expected_alerts = len(app.tables_panel.get_alerts())
        assert expected_conns > 0 and expected_pkts > 0 and expected_alerts > 0

        conn_csv = tmp_path / "e2e_connections.csv"
        pkt_csv = tmp_path / "e2e_packets.csv"
        audit_json = tmp_path / "e2e_audit.json"

        # Export Connections CSV
        monkeypatch.setattr("src.gui.app.filedialog.asksaveasfilename", lambda **_kw: str(conn_csv))
        app.export_connections()
        assert conn_csv.exists()
        with conn_csv.open("r", encoding="utf-8-sig") as f:
            conn_rows = list(csv.reader(f))
        assert conn_rows[0] == [
            "PID", "Process", "Protocol", "Local_IP", "Local_Port",
            "Remote_IP", "Remote_Port", "Status", "External",
        ]
        assert len(conn_rows) == expected_conns + 1

        # Export Packets CSV
        monkeypatch.setattr("src.gui.app.filedialog.asksaveasfilename", lambda **_kw: str(pkt_csv))
        app.export_packets()
        assert pkt_csv.exists()
        with pkt_csv.open("r", encoding="utf-8-sig") as f:
            pkt_rows = list(csv.reader(f))
        assert pkt_rows[0] == [
            "Packet_ID", "Timestamp", "Protocol", "Src_IP", "Src_Port",
            "Dst_IP", "Dst_Port", "Length_Bytes", "TTL", "Flags", "Info",
        ]
        assert len(pkt_rows) == expected_pkts + 1

        # Export Forensic Audit JSON
        monkeypatch.setattr("src.gui.app.filedialog.asksaveasfilename", lambda **_kw: str(audit_json))
        app.export_forensic_audit()
        assert audit_json.exists()
        audit_data = json.loads(audit_json.read_text(encoding="utf-8"))
        assert audit_data["stats"]["total_packets"] == expected_pkts
        assert len(audit_data["connections"]) == expected_conns
        assert len(audit_data["alerts"]) == expected_alerts

        # Click Clear Logs and verify complete reset
        app.clear_logs()
        tk_window.update_idletasks()
        assert app.stats.total_packets == 0
        assert app.stats.active_sockets == 0
        assert app.stats.alert_count == 0
        assert len(app.tables_panel.ports_tree.get_children()) == 0
        assert len(app.tables_panel.packets_tree.get_children()) == 0
        assert len(app.tables_panel.alerts_tree.get_children()) == 0
        assert len(app.charts_panel._recv_history) == 0
    finally:
        app.on_close()
