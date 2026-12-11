"""Tabbed Active Ports/PIDs, Raw Packet Stream, and Anomaly Alerts tables with live filtering."""

from __future__ import annotations

from collections import deque
import tkinter as tk
from tkinter import ttk

from src.gui.styles import StudioFonts, StudioPalette
from src.models.network_models import (
    AlertSeverity,
    AnomalyAlert,
    PacketRecord,
    SocketConnection,
)


def _format_endpoint(ip: str, port: int | None) -> str:
    if not ip:
        return "—"
    return f"{ip}:{port}" if port is not None else ip


class TrafficTablesPanel(tk.Frame):
    """Shared filter bar + 3-tab Treeview studio workspace for ports, packets, and alerts."""

    def __init__(self, parent: tk.Widget, max_packet_buffer: int = 2000) -> None:
        super().__init__(parent, bg=StudioPalette.BG_CANVAS)

        self._max_packet_buffer = max(100, int(max_packet_buffer))
        self._connections: list[SocketConnection] = []
        self._packets: deque[PacketRecord] = deque(maxlen=self._max_packet_buffer)
        self._alerts: list[AnomalyAlert] = []

        self._build_filter_bar()
        self._build_notebook()

    def _build_filter_bar(self) -> None:
        bar = tk.Frame(
            self,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=6,
        )
        bar.pack(side=tk.TOP, fill=tk.X, pady=(0, 6))

        tk.Label(
            bar,
            text="🔍 Search:",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.BODY_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 6))

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.apply_filters())
        self.search_entry = ttk.Entry(
            bar,
            textvariable=self.search_var,
            width=30,
            style="Studio.TEntry",
        )
        self.search_entry.pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(
            bar,
            text="Protocol:",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.BODY_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 6))

        self.protocol_var = tk.StringVar(value="All")
        self.protocol_combo = ttk.Combobox(
            bar,
            textvariable=self.protocol_var,
            values=["All", "TCP", "UDP", "ICMP"],
            state="readonly",
            width=10,
            style="Studio.TCombobox",
        )
        self.protocol_combo.pack(side=tk.LEFT, padx=(0, 12))
        self.protocol_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filters())

        tk.Label(
            bar,
            text="State / Scope:",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.BODY_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 6))

        self.state_var = tk.StringVar(value="All")
        self.state_combo = ttk.Combobox(
            bar,
            textvariable=self.state_var,
            values=["All", "ESTABLISHED", "LISTEN", "CLOSE_WAIT", "External Only"],
            state="readonly",
            width=16,
            style="Studio.TCombobox",
        )
        self.state_combo.pack(side=tk.LEFT, padx=(0, 12))
        self.state_combo.bind("<<ComboboxSelected>>", lambda _e: self.apply_filters())

        ttk.Button(
            bar,
            text="Reset Filters",
            command=self.reset_filters,
            style="Studio.TButton",
        ).pack(side=tk.LEFT)

        self.count_label = tk.Label(
            bar,
            text="Showing 0 sockets | 0 packets | 0 alerts",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.MONO_SMALL,
        )
        self.count_label.pack(side=tk.RIGHT)

    def _create_scrollable_tree(
        self,
        parent: tk.Widget,
        columns: list[tuple[str, str, int, str]],
    ) -> ttk.Treeview:
        container = tk.Frame(parent, bg=StudioPalette.BG_CANVAS)
        container.pack(fill=tk.BOTH, expand=True)

        col_ids = [c[0] for c in columns]
        tree = ttk.Treeview(
            container,
            columns=col_ids,
            show="headings",
            style="Studio.Treeview",
            selectmode="browse",
        )

        for col_id, heading, width, anchor in columns:
            tree.heading(col_id, text=heading, anchor=anchor)
            tree.column(col_id, width=width, minwidth=48, anchor=anchor, stretch=True)

        vsb = ttk.Scrollbar(
            container,
            orient="vertical",
            command=tree.yview,
            style="Studio.Vertical.TScrollbar",
        )
        hsb = ttk.Scrollbar(
            container,
            orient="horizontal",
            command=tree.xview,
            style="Studio.Horizontal.TScrollbar",
        )
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)
        return tree

    def _build_notebook(self) -> None:
        self.notebook = ttk.Notebook(self, style="Studio.TNotebook")
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Active Ports & PIDs
        ports_tab = tk.Frame(self.notebook, bg=StudioPalette.BG_CANVAS)
        self.notebook.add(ports_tab, text="🔌 Active Ports & PIDs")
        self.ports_tree = self._create_scrollable_tree(
            ports_tab,
            [
                ("pid", "PID", 75, "e"),
                ("process", "Process", 180, "w"),
                ("proto", "Proto", 68, "center"),
                ("local", "Local Address", 200, "w"),
                ("remote", "Remote Address", 210, "w"),
                ("state", "State", 120, "center"),
                ("scope", "Scope", 105, "center"),
            ],
        )
        self.ports_tree.tag_configure("normal", foreground=StudioPalette.TEXT_PRIMARY)
        self.ports_tree.tag_configure("external", foreground=StudioPalette.ACCENT_ORANGE)
        self.ports_tree.tag_configure("close_wait", foreground=StudioPalette.ACCENT_CRIMSON)

        # Tab 2: Raw Packet Stream
        packets_tab = tk.Frame(self.notebook, bg=StudioPalette.BG_CANVAS)
        self.notebook.add(packets_tab, text="📦 Raw Packet Stream")
        self.packets_tree = self._create_scrollable_tree(
            packets_tab,
            [
                ("id", "#", 64, "e"),
                ("time", "Time", 100, "center"),
                ("proto", "Proto", 64, "center"),
                ("src", "Source", 185, "w"),
                ("dst", "Destination", 185, "w"),
                ("bytes", "Bytes", 70, "e"),
                ("ttl", "TTL", 54, "e"),
                ("flags", "Flags", 110, "center"),
                ("info", "Info", 300, "w"),
            ],
        )
        self.packets_tree.tag_configure("TCP", foreground=StudioPalette.ACCENT_CYAN)
        self.packets_tree.tag_configure("UDP", foreground=StudioPalette.ACCENT_LIME)
        self.packets_tree.tag_configure("ICMP", foreground=StudioPalette.ACCENT_ORANGE)
        self.packets_tree.tag_configure("OTHER", foreground=StudioPalette.TEXT_MUTED)

        # Tab 3: Socket Leaks & Telemetry Alerts
        alerts_tab = tk.Frame(self.notebook, bg=StudioPalette.BG_CANVAS)
        self.notebook.add(alerts_tab, text="🚨 Socket Leaks & Telemetry Alerts")
        self.alerts_tree = self._create_scrollable_tree(
            alerts_tab,
            [
                ("time", "Time", 88, "center"),
                ("severity", "Severity", 92, "center"),
                ("rule", "Rule", 175, "w"),
                ("pid", "PID", 70, "e"),
                ("process", "Process", 160, "w"),
                ("summary", "Summary", 270, "w"),
                ("details", "Details", 340, "w"),
            ],
        )
        self.alerts_tree.tag_configure(
            AlertSeverity.CRITICAL.value,
            foreground=StudioPalette.ACCENT_CRIMSON,
        )
        self.alerts_tree.tag_configure(
            AlertSeverity.WARNING.value,
            foreground=StudioPalette.ACCENT_ORANGE,
        )
        self.alerts_tree.tag_configure(
            AlertSeverity.INFO.value,
            foreground=StudioPalette.ACCENT_CYAN,
        )

    def reset_filters(self) -> None:
        """Reset all search and dropdown filters to defaults."""
        self.search_var.set("")
        self.protocol_var.set("All")
        self.state_var.set("All")
        self.apply_filters()

    def set_connections(self, connections: list[SocketConnection]) -> None:
        """Replace the active connections dataset and refresh Tab 1."""
        self._connections = list(connections)
        self._refresh_ports_tree()
        self._update_count_label()

    def append_packets(self, packets: list[PacketRecord]) -> None:
        """Append captured packets respecting MAX_PACKET_BUFFER and refresh Tab 2."""
        if not packets:
            return
        self._packets.extend(packets)
        self._refresh_packets_tree()
        self._update_count_label()

    def append_alerts(self, alerts: list[AnomalyAlert]) -> None:
        """Append newly triggered anomaly alerts and refresh Tab 3."""
        if not alerts:
            return
        self._alerts.extend(alerts)
        self._refresh_alerts_tree()
        self._update_count_label()

    def clear_all(self) -> None:
        """Clear all datasets and empty all 3 Treeviews."""
        self._connections.clear()
        self._packets.clear()
        self._alerts.clear()
        self.apply_filters()

    def get_connections(self) -> list[SocketConnection]:
        """Return the current connections list."""
        return list(self._connections)

    def get_packets(self) -> list[PacketRecord]:
        """Return buffered packets in chronological order."""
        return list(self._packets)

    def get_alerts(self) -> list[AnomalyAlert]:
        """Return all recorded alerts."""
        return list(self._alerts)

    def apply_filters(self) -> None:
        """Re-apply search, protocol, and state/scope filters across all 3 tabs."""
        self._refresh_ports_tree()
        self._refresh_packets_tree()
        self._refresh_alerts_tree()
        self._update_count_label()

    def _matches_connection(self, conn: SocketConnection, query: str, proto: str, state: str) -> bool:
        if proto != "All" and conn.protocol.value != proto:
            return False
        if state == "External Only":
            if not conn.is_external:
                return False
        elif state != "All" and conn.status != state:
            return False

        if query:
            haystack = (
                f"{conn.pid} {conn.process_name} {conn.local_ip}:{conn.local_port} "
                f"{conn.remote_ip}:{conn.remote_port or ''} {conn.status}"
            ).lower()
            if query not in haystack:
                return False
        return True

    def _matches_packet(self, pkt: PacketRecord, query: str, proto: str) -> bool:
        if proto != "All" and pkt.protocol.value != proto:
            return False
        if query:
            haystack = (
                f"{pkt.packet_id} {pkt.protocol.value} {pkt.src_ip}:{pkt.src_port or ''} "
                f"{pkt.dst_ip}:{pkt.dst_port or ''} {pkt.tcp_flags} {pkt.info}"
            ).lower()
            if query not in haystack:
                return False
        return True

    def _matches_alert(self, alert: AnomalyAlert, query: str) -> bool:
        if not query:
            return True
        haystack = (
            f"{alert.severity.value} {alert.rule_name} {alert.pid or ''} "
            f"{alert.process_name} {alert.summary} {alert.details}"
        ).lower()
        return query in haystack

    def _refresh_ports_tree(self) -> None:
        tree = self.ports_tree
        tree.delete(*tree.get_children())

        query = self.search_var.get().strip().lower()
        proto = self.protocol_var.get()
        state = self.state_var.get()

        for conn in self._connections:
            if not self._matches_connection(conn, query, proto, state):
                continue
            scope = "EXTERNAL" if conn.is_external else "LOCAL"
            if conn.status == "CLOSE_WAIT":
                tag = "close_wait"
            elif conn.is_external:
                tag = "external"
            else:
                tag = "normal"

            tree.insert(
                "",
                tk.END,
                values=(
                    conn.pid,
                    conn.process_name,
                    conn.protocol.value,
                    _format_endpoint(conn.local_ip, conn.local_port),
                    _format_endpoint(conn.remote_ip, conn.remote_port),
                    conn.status,
                    scope,
                ),
                tags=(tag,),
            )

    def _refresh_packets_tree(self) -> None:
        tree = self.packets_tree
        tree.delete(*tree.get_children())

        query = self.search_var.get().strip().lower()
        proto = self.protocol_var.get()

        # Render newest packets first for rapid inspection while keeping buffer capped
        for pkt in reversed(self._packets):
            if not self._matches_packet(pkt, query, proto):
                continue
            tree.insert(
                "",
                tk.END,
                values=(
                    pkt.packet_id,
                    pkt.timestamp,
                    pkt.protocol.value,
                    _format_endpoint(pkt.src_ip, pkt.src_port),
                    _format_endpoint(pkt.dst_ip, pkt.dst_port),
                    pkt.length_bytes,
                    pkt.ttl,
                    pkt.tcp_flags or "—",
                    pkt.info,
                ),
                tags=(pkt.protocol.value,),
            )

    def _refresh_alerts_tree(self) -> None:
        tree = self.alerts_tree
        tree.delete(*tree.get_children())

        query = self.search_var.get().strip().lower()
        for alert in reversed(self._alerts):
            if not self._matches_alert(alert, query):
                continue
            tree.insert(
                "",
                tk.END,
                values=(
                    alert.timestamp,
                    alert.severity.value,
                    alert.rule_name,
                    "" if alert.pid is None else alert.pid,
                    alert.process_name,
                    alert.summary,
                    alert.details,
                ),
                tags=(alert.severity.value,),
            )

    def _update_count_label(self) -> None:
        shown_ports = len(self.ports_tree.get_children())
        shown_pkts = len(self.packets_tree.get_children())
        shown_alerts = len(self.alerts_tree.get_children())
        self.count_label.configure(
            text=f"Showing {shown_ports} sockets | {shown_pkts} packets | {shown_alerts} alerts"
        )
