"""Full threaded capture coordinator and native Windows diagnostics studio GUI."""

from __future__ import annotations

import queue
import sys
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Optional

from src.core.anomaly_detector import NetworkAnomalyDetector
from src.core.demo_traffic import DemoTrafficSimulator
from src.core.log_exporter import (
    export_connections_csv,
    export_forensic_json,
    export_packets_csv,
)
from src.core.port_monitor import PortAndBandwidthMonitor
from src.core.raw_sniffer import RawSocketSniffer
from src.gui.components.kpi_strip import KpiStrip
from src.gui.components.toolbar import StudioToolbar
from src.gui.components.traffic_charts import TrafficChartsPanel
from src.gui.components.traffic_tables import TrafficTablesPanel
from src.gui.styles import StudioFonts, StudioPalette, apply_sonar_slate_theme
from src.models.network_models import CaptureStats, PacketRecord, ProtocolType
from src.utils.config import AppConfig, load_config
from src.utils.logger import get_logger
from src.utils.privileges import is_windows_admin, list_local_ipv4_interfaces


def resolve_asset_path(relative_path: str) -> Path:
    """Resolve an asset path cleanly both in dev mode and inside a PyInstaller bundle."""
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent.parent))
    return base_dir / relative_path


class NetworkSnifferApp:
    """High-DPI native Windows network diagnostics studio with threaded capture coordination."""

    def __init__(self, root: tk.Tk, config: Optional[AppConfig] = None) -> None:
        self.root = root
        self.config = config or load_config()
        self._logger = get_logger()
        self.is_admin = is_windows_admin()
        self.interfaces = list_local_ipv4_interfaces()

        # Core engines
        self.port_monitor = PortAndBandwidthMonitor()
        self.anomaly_detector = NetworkAnomalyDetector(
            close_wait_threshold=self.config.close_wait_leak_threshold,
            socket_growth_threshold=self.config.socket_growth_spike_threshold,
            watched_ports=self.config.watched_ports,
        )
        self.demo_simulator = DemoTrafficSimulator()
        self.raw_sniffer: Optional[RawSocketSniffer] = None

        # Thread-safe packet bridge & runtime state
        self._packet_queue: queue.Queue[PacketRecord] = queue.Queue(
            maxsize=max(2000, self.config.max_packet_buffer * 2)
        )
        self.stats = CaptureStats()
        self._is_capturing = False
        self._is_demo_mode = False
        self._poll_job_id: Optional[str] = None
        self._last_poll_mono: float = time.monotonic()

        # Configure window
        self.root.title("Local Port & Network Traffic Sniffer — Network Diagnostics Studio")
        self.root.geometry("1380x860")
        self.root.minsize(1140, 720)
        apply_sonar_slate_theme(self.root)
        self._apply_window_icon()

        # Assemble studio layout
        self.main_container = tk.Frame(self.root, bg=StudioPalette.BG_CANVAS, padx=10, pady=8)
        self.main_container.pack(fill=tk.BOTH, expand=True)

        self.toolbar = StudioToolbar(
            self.main_container,
            interfaces=self.interfaces,
            is_admin=self.is_admin,
            on_toggle_capture=self.toggle_capture,
            on_toggle_demo=self.toggle_demo_mode,
            on_clear_logs=self.clear_logs,
            on_export_connections=self.export_connections,
            on_export_packets=self.export_packets,
            on_export_forensic_json=self.export_forensic_audit,
        )
        self.toolbar.pack(side=tk.TOP, fill=tk.X, pady=(0, 8))

        self.kpi_strip = KpiStrip(self.main_container)
        self.kpi_strip.pack(side=tk.TOP, fill=tk.X, pady=(0, 8))

        self.charts_panel = TrafficChartsPanel(self.main_container)
        self.charts_panel.pack(side=tk.TOP, fill=tk.X, pady=(0, 8))

        self.tables_panel = TrafficTablesPanel(
            self.main_container,
            max_packet_buffer=self.config.max_packet_buffer,
        )
        self.tables_panel.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        # Bottom status bar
        status_frame = tk.Frame(
            self.root,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=5,
        )
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)

        initial_msg = (
            "Ready (Administrator) — Click '▶ Start Capture' for full SIO_RCVALL raw packet & port monitoring."
            if self.is_admin
            else "Ready (Standard User) — Click '▶ Start Capture' for Live Port/PID & Bandwidth monitoring, or '🧪 Offline Demo Mode' to preview raw packets & leak alerts."
        )
        self.status_var = tk.StringVar(value=initial_msg)
        self.status_label = tk.Label(
            status_frame,
            textvariable=self.status_var,
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.MONO_SMALL,
            anchor="w",
        )
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _apply_window_icon(self) -> None:
        icon_path = resolve_asset_path("assets/app_icon.ico")
        if icon_path.exists():
            try:
                self.root.iconbitmap(default=str(icon_path))
            except tk.TclError:
                pass

    def set_status(self, message: str, color: str = StudioPalette.TEXT_MUTED) -> None:
        """Update the bottom studio status bar text and color."""
        self.status_var.set(message)
        self.status_label.configure(fg=color)

    def _enqueue_packet(self, record: PacketRecord) -> None:
        """Thread-safe packet callback invoked by RawSocketSniffer's background thread."""
        try:
            self._packet_queue.put_nowait(record)
        except queue.Full:
            try:
                self._packet_queue.get_nowait()
                self._packet_queue.put_nowait(record)
            except queue.Empty:
                pass

    def _drain_packet_queue(self) -> list[PacketRecord]:
        drained: list[PacketRecord] = []
        while True:
            try:
                drained.append(self._packet_queue.get_nowait())
            except queue.Empty:
                break
        return drained

    def _cancel_poll_loop(self) -> None:
        if self._poll_job_id is not None:
            try:
                self.root.after_cancel(self._poll_job_id)
            except tk.TclError:
                pass
            self._poll_job_id = None

    def _stop_raw_sniffer(self) -> None:
        if self.raw_sniffer is not None:
            try:
                self.raw_sniffer.stop()
            except Exception as exc:
                self._logger.debug("Error stopping RawSocketSniffer: %s", exc)
            self.raw_sniffer = None

    def toggle_capture(self) -> None:
        """Start or stop live capture (Raw Sockets if Admin + psutil Port/Bandwidth Monitor)."""
        if self._is_capturing:
            self._stop_live_capture()
            return

        if self._is_demo_mode:
            self._stop_demo_mode()

        bind_ip = self.toolbar.get_selected_ip()
        self.raw_sniffer = RawSocketSniffer(
            bind_ip=bind_ip,
            on_packet=self._enqueue_packet,
            start_packet_id=self.stats.total_packets + 1,
        )
        raw_ok, raw_msg = self.raw_sniffer.start()

        self._is_capturing = True
        self.toolbar.set_capturing_state(True)
        self._last_poll_mono = time.monotonic()

        if raw_ok:
            self.set_status(f"LIVE CAPTURE ACTIVE — {raw_msg}", StudioPalette.ACCENT_LIME)
        else:
            self.raw_sniffer = None
            self.set_status(
                f"LIVE PORT/PID + BANDWIDTH ACTIVE ({bind_ip}) — {raw_msg} Tip: Try '🧪 Offline Demo Mode' to inspect raw packet & leak alerts.",
                StudioPalette.ACCENT_ORANGE,
            )

        self._poll_tick()

    def _stop_live_capture(self) -> None:
        self._is_capturing = False
        self._cancel_poll_loop()
        self._stop_raw_sniffer()
        self.toolbar.set_capturing_state(False)
        self.set_status("Live capture stopped.", StudioPalette.TEXT_MUTED)

    def toggle_demo_mode(self) -> None:
        """Start or stop the Offline Demo Traffic & Leak Simulator."""
        if self._is_demo_mode:
            self._stop_demo_mode()
            return

        if self._is_capturing:
            self._stop_live_capture()

        self.clear_logs()
        self.demo_simulator.reset()
        self._is_demo_mode = True
        self.toolbar.set_demo_state(True)
        self._last_poll_mono = time.monotonic()
        self.set_status(
            "OFFLINE DEMO MODE ACTIVE — Simulating local services, CLOSE_WAIT socket leak, and unauthorized external telemetry.",
            StudioPalette.ACCENT_ORANGE,
        )
        self._poll_tick()

    def _stop_demo_mode(self) -> None:
        self._is_demo_mode = False
        self._cancel_poll_loop()
        self.toolbar.set_demo_state(False)
        self.set_status("Offline Demo Mode stopped.", StudioPalette.TEXT_MUTED)

    def _record_packet_stats(self, packets: list[PacketRecord], elapsed_sec: float) -> None:
        for pkt in packets:
            self.stats.total_packets += 1
            if pkt.protocol == ProtocolType.TCP:
                self.stats.tcp_packets += 1
            elif pkt.protocol == ProtocolType.UDP:
                self.stats.udp_packets += 1
            elif pkt.protocol == ProtocolType.ICMP:
                self.stats.icmp_packets += 1
            else:
                self.stats.other_packets += 1

        self.stats.packets_per_sec = len(packets) / max(0.2, elapsed_sec)

    def _poll_tick(self) -> None:
        """Periodic UI-thread update pulling live or demo telemetry into charts and tables."""
        if not self._is_capturing and not self._is_demo_mode:
            return

        now_mono = time.monotonic()
        elapsed = max(0.2, now_mono - self._last_poll_mono)
        self._last_poll_mono = now_mono

        if self._is_demo_mode:
            connections, new_packets, bandwidth = self.demo_simulator.generate_tick()
        else:
            connections = self.port_monitor.snapshot_connections()
            bandwidth = self.port_monitor.sample_bandwidth()
            new_packets = self._drain_packet_queue()

        new_alerts = self.anomaly_detector.evaluate(connections)

        # Update aggregated stats
        self._record_packet_stats(new_packets, elapsed)
        self.stats.active_sockets = len(connections)
        self.stats.close_wait_sockets = sum(1 for c in connections if c.status == "CLOSE_WAIT")
        self.stats.alert_count += len(new_alerts)

        # Update UI components
        self.kpi_strip.update_metrics(bandwidth, self.stats)
        self.charts_panel.push_bandwidth(bandwidth)
        self.charts_panel.update_protocol_counts(self.stats)
        self.tables_panel.set_connections(connections)
        if new_packets:
            self.tables_panel.append_packets(new_packets)
        if new_alerts:
            self.tables_panel.append_alerts(new_alerts)

        self._poll_job_id = self.root.after(self.config.poll_interval_ms, self._poll_tick)

    def clear_logs(self) -> None:
        """Clear packet queue, tables, charts, detector state, and KPI counters."""
        self._drain_packet_queue()
        self.anomaly_detector.reset()
        self.stats = CaptureStats()
        self.kpi_strip.update_metrics(None, self.stats)
        self.charts_panel.clear()
        self.tables_panel.clear_all()
        self.set_status("Cleared all captured packets, sockets, charts, and anomaly alerts.")

    def _default_export_name(self, prefix: str, ext: str) -> str:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return f"{prefix}_{stamp}.{ext}"

    def export_connections(self) -> None:
        """Export current active socket connections to CSV via Save dialog."""
        path = filedialog.asksaveasfilename(
            title="Export Active Connections CSV",
            defaultextension=".csv",
            initialfile=self._default_export_name("connections", "csv"),
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            conns = self.tables_panel.get_connections()
            export_connections_csv(conns, path)
            self.set_status(
                f"Exported {len(conns)} connections to {path}",
                StudioPalette.ACCENT_LIME,
            )
        except Exception as exc:
            self._logger.error("Failed to export connections CSV: %s", exc)
            messagebox.showerror("Export Failed", f"Could not export Connections CSV:\n{exc}")

    def export_packets(self) -> None:
        """Export buffered captured packets to CSV via Save dialog."""
        path = filedialog.asksaveasfilename(
            title="Export Captured Packets CSV",
            defaultextension=".csv",
            initialfile=self._default_export_name("packets", "csv"),
            filetypes=[("CSV Files", "*.csv"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            pkts = self.tables_panel.get_packets()
            export_packets_csv(pkts, path)
            self.set_status(
                f"Exported {len(pkts)} packets to {path}",
                StudioPalette.ACCENT_LIME,
            )
        except Exception as exc:
            self._logger.error("Failed to export packets CSV: %s", exc)
            messagebox.showerror("Export Failed", f"Could not export Packets CSV:\n{exc}")

    def export_forensic_audit(self) -> None:
        """Export complete forensic audit snapshot (stats, connections, alerts) to JSON."""
        path = filedialog.asksaveasfilename(
            title="Export Forensic Audit JSON",
            defaultextension=".json",
            initialfile=self._default_export_name("forensic_audit", "json"),
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            conns = self.tables_panel.get_connections()
            alerts = self.tables_panel.get_alerts()
            export_forensic_json(self.stats, conns, alerts, path)
            self.set_status(
                f"Exported Forensic Audit JSON ({len(conns)} sockets, {len(alerts)} alerts) to {path}",
                StudioPalette.ACCENT_LIME,
            )
        except Exception as exc:
            self._logger.error("Failed to export forensic audit JSON: %s", exc)
            messagebox.showerror("Export Failed", f"Could not export Forensic Audit JSON:\n{exc}")

    def on_close(self) -> None:
        """Cleanly stop raw socket capture, cancel scheduled timers, and exit."""
        self._is_capturing = False
        self._is_demo_mode = False
        self._cancel_poll_loop()
        self._stop_raw_sniffer()
        self.root.destroy()
