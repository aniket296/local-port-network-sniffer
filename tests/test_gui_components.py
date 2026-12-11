"""Automated Tkinter/TTK component, chart edge-case, and filter table tests."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from src.gui.components.kpi_strip import KpiStrip, format_throughput
from src.gui.components.toolbar import StudioToolbar
from src.gui.components.traffic_charts import TrafficChartsPanel
from src.gui.components.traffic_tables import TrafficTablesPanel
from src.gui.styles import StudioPalette, apply_sonar_slate_theme
from src.models.network_models import (
    AlertSeverity,
    AnomalyAlert,
    BandwidthSample,
    CaptureStats,
    PacketRecord,
    ProtocolType,
    SocketConnection,
)


def _find_buttons(widget: tk.Widget) -> list[ttk.Button]:
    found: list[ttk.Button] = []
    for child in widget.winfo_children():
        if isinstance(child, ttk.Button):
            found.append(child)
        found.extend(_find_buttons(child))
    return found


def test_toolbar_controls_callbacks_and_elevation_badges() -> None:
    root = tk.Tk()
    root.withdraw()
    try:
        apply_sonar_slate_theme(root)
        calls: list[str] = []

        # Standard user badge + all callback invocations
        tb_std = StudioToolbar(
            root,
            interfaces=[("Ethernet", "192.168.1.25"), ("Loopback", "127.0.0.1")],
            is_admin=False,
            on_toggle_capture=lambda: calls.append("capture"),
            on_toggle_demo=lambda: calls.append("demo"),
            on_clear_logs=lambda: calls.append("clear"),
            on_export_connections=lambda: calls.append("exp_conn"),
            on_export_packets=lambda: calls.append("exp_pkt"),
            on_export_forensic_json=lambda: calls.append("exp_json"),
        )
        tb_std.pack(fill=tk.X)
        root.update_idletasks()

        assert "STANDARD (PORT MONITOR)" in tb_std.elevation_badge.cget("text")
        assert tb_std.get_selected_ip() == "192.168.1.25"

        # Switch selected interface to Loopback
        tb_std.iface_var.set("Loopback (127.0.0.1)")
        assert tb_std.get_selected_ip() == "127.0.0.1"

        # Invoke every toolbar button and verify callback dispatch
        buttons = _find_buttons(tb_std)
        assert len(buttons) == 6
        for btn in buttons:
            btn.invoke()
        assert set(calls) == {"capture", "demo", "clear", "exp_conn", "exp_pkt", "exp_json"}

        # Toggle button visual states
        tb_std.set_capturing_state(True)
        assert "Stop Capture" in tb_std.capture_btn.cget("text")
        assert str(tb_std.iface_combo.cget("state")) == "disabled"
        tb_std.set_capturing_state(False)
        assert "Start Capture" in tb_std.capture_btn.cget("text")
        assert str(tb_std.iface_combo.cget("state")) == "readonly"

        tb_std.set_demo_state(True)
        assert "Stop Demo" in tb_std.demo_btn.cget("text")
        tb_std.set_demo_state(False)
        assert "Offline Demo Mode" in tb_std.demo_btn.cget("text")

        # Admin elevation badge
        tb_admin = StudioToolbar(
            root,
            interfaces=[("Wi-Fi", "10.0.0.8")],
            is_admin=True,
            on_toggle_capture=lambda: None,
            on_toggle_demo=lambda: None,
            on_clear_logs=lambda: None,
            on_export_connections=lambda: None,
            on_export_packets=lambda: None,
            on_export_forensic_json=lambda: None,
        )
        tb_admin.pack(fill=tk.X)
        root.update_idletasks()
        assert "ADMIN (RAW SOCKETS)" in tb_admin.elevation_badge.cget("text")
        assert tb_admin.elevation_badge.cget("fg") == StudioPalette.ACCENT_LIME
    finally:
        root.destroy()


def test_kpi_strip_formatting_and_alert_color_states() -> None:
    assert format_throughput(0.0) == "0.0 KB/s"
    assert format_throughput(512.4) == "512.4 KB/s"
    assert format_throughput(2450.0) == "2.39 MB/s"

    root = tk.Tk()
    root.withdraw()
    try:
        apply_sonar_slate_theme(root)
        kpi = KpiStrip(root)
        kpi.pack(fill=tk.X)
        root.update_idletasks()

        # 0 KB/s + 0 alerts (Lime)
        kpi.update_metrics(
            BandwidthSample("12:00:00", 0.0, 0.0, 0, 0),
            CaptureStats(total_packets=0, packets_per_sec=0.0, active_sockets=12, close_wait_sockets=0, alert_count=0),
        )
        assert kpi.download_card._value_lbl.cget("text") == "0.0 KB/s"
        assert kpi.alerts_card._value_lbl.cget("fg") == StudioPalette.ACCENT_LIME

        # 512.4 KB/s download, 2450.0 KB/s upload (MB/s), CLOSE_WAIT > 0, alerts > 0 (Crimson)
        kpi.update_metrics(
            BandwidthSample("12:00:01", 512.4, 2450.0, 2_097_152, 4_194_304),
            CaptureStats(total_packets=340, packets_per_sec=28.5, active_sockets=45, close_wait_sockets=6, alert_count=3),
        )
        root.update_idletasks()
        assert kpi.download_card._value_lbl.cget("text") == "512.4 KB/s"
        assert kpi.upload_card._value_lbl.cget("text") == "2.39 MB/s"
        assert kpi.sockets_card._value_lbl.cget("text") == "45"
        assert "CLOSE_WAIT: 6" in kpi.sockets_card._sub_lbl.cget("text")
        assert kpi.packets_card._value_lbl.cget("text") == "340"
        assert "28.5 pkt/s" in kpi.packets_card._sub_lbl.cget("text")
        assert kpi.alerts_card._value_lbl.cget("text") == "3"
        assert kpi.alerts_card._value_lbl.cget("fg") == StudioPalette.ACCENT_CRIMSON
    finally:
        root.destroy()


def test_traffic_charts_empty_flat_zero_spike_and_resizes() -> None:
    root = tk.Tk()
    root.withdraw()
    try:
        apply_sonar_slate_theme(root)
        charts = TrafficChartsPanel(root)
        charts.pack(fill=tk.BOTH, expand=True)
        root.update_idletasks()

        # 1) Empty state & zero packet counts
        charts.redraw()
        assert len(charts.bw_canvas.find_all()) > 0
        assert len(charts.proto_canvas.find_all()) > 0

        # 2) Flat zero-traffic history (60 samples of 0.0 KB/s)
        for idx in range(60):
            charts.push_bandwidth(BandwidthSample(f"12:00:{idx:02d}", 0.0, 0.0, 0, 0))
        charts.update_protocol_counts(CaptureStats())
        root.update_idletasks()
        assert len(charts.bw_canvas.find_all()) > 0

        # 3) Sudden high-bandwidth spike (10,000 KB/s) + protocol bars
        charts.push_bandwidth(BandwidthSample("12:01:00", 10_000.0, 4_500.0, 50_000_000, 20_000_000))
        charts.update_protocol_counts(
            CaptureStats(total_packets=200, tcp_packets=140, udp_packets=40, icmp_packets=15, other_packets=5)
        )

        # Simulate extreme and normal <Configure> canvas resize events
        for w, h in ((1, 1), (800, 260), (320, 140)):
            charts.bw_canvas.configure(width=w, height=h)
            charts.proto_canvas.configure(width=w, height=h)
            root.update_idletasks()
            charts.bw_canvas.event_generate("<Configure>", width=w, height=h)
            charts.proto_canvas.event_generate("<Configure>", width=w, height=h)
            root.update_idletasks()
            assert len(charts.bw_canvas.find_all()) > 0
            assert len(charts.proto_canvas.find_all()) > 0
    finally:
        root.destroy()


def test_traffic_tables_multi_field_filtering_and_buffer_cap() -> None:
    root = tk.Tk()
    root.withdraw()
    try:
        apply_sonar_slate_theme(root)
        tables = TrafficTablesPanel(root, max_packet_buffer=100)
        tables.pack(fill=tk.BOTH, expand=True)
        root.update_idletasks()

        conns = [
            SocketConnection(101, "python.exe", ProtocolType.TCP, "127.0.0.1", 8000, "", None, "LISTEN", False),
            SocketConnection(202, "leaky_worker.exe", ProtocolType.TCP, "127.0.0.1", 56001, "127.0.0.1", 8000, "CLOSE_WAIT", False),
            SocketConnection(303, "chrome.exe", ProtocolType.UDP, "192.168.1.42", 53512, "8.8.8.8", 53, "NONE", True),
            SocketConnection(404, "telemetry_agent.exe", ProtocolType.TCP, "192.168.1.42", 60444, "198.51.100.77", 4444, "ESTABLISHED", True),
        ]
        tables.set_connections(conns)
        assert len(tables.ports_tree.get_children()) == 4

        # Filter by process name
        tables.search_var.set("leaky")
        assert len(tables.ports_tree.get_children()) == 1
        # Filter by PID
        tables.search_var.set("303")
        assert len(tables.ports_tree.get_children()) == 1
        # Filter by IP
        tables.search_var.set("198.51.100.77")
        assert len(tables.ports_tree.get_children()) == 1
        # Filter by port
        tables.search_var.set("8000")
        assert len(tables.ports_tree.get_children()) == 2

        tables.reset_filters()
        assert len(tables.ports_tree.get_children()) == 4

        # Protocol dropdown filter
        tables.protocol_var.set("UDP")
        tables.apply_filters()
        assert len(tables.ports_tree.get_children()) == 1

        # State / Scope filter: CLOSE_WAIT & External Only
        tables.protocol_var.set("All")
        tables.state_var.set("CLOSE_WAIT")
        tables.apply_filters()
        assert len(tables.ports_tree.get_children()) == 1

        tables.state_var.set("External Only")
        tables.apply_filters()
        assert len(tables.ports_tree.get_children()) == 2
        tables.reset_filters()

        # Rolling MAX_PACKET_BUFFER cap enforcement (insert 160 packets into 100-packet cap)
        protos = [ProtocolType.TCP, ProtocolType.UDP, ProtocolType.ICMP]
        packets = [
            PacketRecord(
                packet_id=i + 1,
                timestamp="12:00:00.000",
                protocol=protos[i % 3],
                src_ip="192.168.1.42",
                src_port=50000 + i if protos[i % 3] != ProtocolType.ICMP else None,
                dst_ip="8.8.8.8",
                dst_port=443 if protos[i % 3] == ProtocolType.TCP else (53 if protos[i % 3] == ProtocolType.UDP else None),
                length_bytes=64,
                ttl=64,
                tcp_flags="ACK" if protos[i % 3] == ProtocolType.TCP else "",
                info=f"pkt-{i + 1}",
            )
            for i in range(160)
        ]
        tables.append_packets(packets)
        assert len(tables.get_packets()) == 100
        assert len(tables.packets_tree.get_children()) == 100
        # Verify oldest 60 were evicted (buffer starts at packet_id 61)
        assert tables.get_packets()[0].packet_id == 61
        assert tables.get_packets()[-1].packet_id == 160

        # Protocol filter on Raw Packet Stream (ICMP)
        tables.protocol_var.set("ICMP")
        tables.apply_filters()
        icmp_rows = len(tables.packets_tree.get_children())
        assert icmp_rows > 0 and icmp_rows < 100
        tables.reset_filters()

        # Tab 3: Anomaly Alerts filtering
        alerts = [
            AnomalyAlert("ALRT-0001", "12:00:01", AlertSeverity.CRITICAL, "CLOSE_WAIT_LEAK", 202, "leaky_worker.exe", "leak", "details"),
            AnomalyAlert("ALRT-0002", "12:00:02", AlertSeverity.WARNING, "EXTERNAL_TELEMETRY", 404, "telemetry_agent.exe", "ext", "details"),
        ]
        tables.append_alerts(alerts)
        assert len(tables.alerts_tree.get_children()) == 2
        tables.search_var.set("CLOSE_WAIT_LEAK")
        assert len(tables.alerts_tree.get_children()) == 1

        tables.clear_all()
        assert len(tables.ports_tree.get_children()) == 0
        assert len(tables.packets_tree.get_children()) == 0
        assert len(tables.alerts_tree.get_children()) == 0
    finally:
        root.destroy()
