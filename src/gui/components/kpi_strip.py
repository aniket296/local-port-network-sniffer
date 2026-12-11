"""Five elevated live telemetry KPI cards for bandwidth, sockets, packets, and alerts."""

from __future__ import annotations

import tkinter as tk

from src.gui.styles import StudioFonts, StudioPalette
from src.models.network_models import BandwidthSample, CaptureStats


def format_throughput(kbps: float) -> str:
    """Format KB/s value cleanly as KB/s or MB/s."""
    val = max(0.0, kbps)
    if val >= 1024.0:
        return f"{val / 1024.0:.2f} MB/s"
    return f"{val:.1f} KB/s"


class _KpiCard(tk.Frame):
    """Single elevated telemetry metric card with accent bar, value, and subtitle."""

    def __init__(
        self,
        parent: tk.Widget,
        title: str,
        accent_color: str,
        initial_value: str,
        initial_sub: str,
    ) -> None:
        super().__init__(
            parent,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
        )
        self._default_accent = accent_color

        self._accent_bar = tk.Frame(self, bg=accent_color, height=3)
        self._accent_bar.pack(side=tk.TOP, fill=tk.X)

        body = tk.Frame(self, bg=StudioPalette.BG_SURFACE, padx=12, pady=8)
        body.pack(fill=tk.BOTH, expand=True)

        self._title_lbl = tk.Label(
            body,
            text=title.upper(),
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.KPI_LABEL,
            anchor="w",
        )
        self._title_lbl.pack(fill=tk.X)

        self._value_lbl = tk.Label(
            body,
            text=initial_value,
            bg=StudioPalette.BG_SURFACE,
            fg=accent_color,
            font=StudioFonts.KPI_VALUE,
            anchor="w",
        )
        self._value_lbl.pack(fill=tk.X, pady=(2, 1))

        self._sub_lbl = tk.Label(
            body,
            text=initial_sub,
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.KPI_SUB,
            anchor="w",
        )
        self._sub_lbl.pack(fill=tk.X)

    def update_metric(self, value: str, sub: str, accent: str | None = None) -> None:
        """Update card value, subtitle, and optional dynamic accent color."""
        color = accent or self._default_accent
        self._value_lbl.configure(text=value, fg=color)
        self._sub_lbl.configure(text=sub)
        self._accent_bar.configure(bg=color)


class KpiStrip(tk.Frame):
    """Horizontal 5-card live telemetry KPI strip."""

    def __init__(self, parent: tk.Widget) -> None:
        super().__init__(parent, bg=StudioPalette.BG_CANVAS)

        for col in range(5):
            self.grid_columnconfigure(col, weight=1, uniform="kpi")

        self.download_card = _KpiCard(
            self,
            title="Download Speed",
            accent_color=StudioPalette.ACCENT_LIME,
            initial_value="0.0 KB/s",
            initial_sub="Inbound throughput",
        )
        self.download_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        self.upload_card = _KpiCard(
            self,
            title="Upload Speed",
            accent_color=StudioPalette.ACCENT_ORANGE,
            initial_value="0.0 KB/s",
            initial_sub="Outbound throughput",
        )
        self.upload_card.grid(row=0, column=1, sticky="nsew", padx=3)

        self.sockets_card = _KpiCard(
            self,
            title="Active Sockets",
            accent_color=StudioPalette.ACCENT_CYAN,
            initial_value="0",
            initial_sub="CLOSE_WAIT: 0",
        )
        self.sockets_card.grid(row=0, column=2, sticky="nsew", padx=3)

        self.packets_card = _KpiCard(
            self,
            title="Packets Captured",
            accent_color=StudioPalette.TEXT_PRIMARY,
            initial_value="0",
            initial_sub="0.0 pkt/s",
        )
        self.packets_card.grid(row=0, column=3, sticky="nsew", padx=3)

        self.alerts_card = _KpiCard(
            self,
            title="Anomaly Alerts",
            accent_color=StudioPalette.ACCENT_LIME,
            initial_value="0",
            initial_sub="No active leaks",
        )
        self.alerts_card.grid(row=0, column=4, sticky="nsew", padx=(6, 0))

    def update_metrics(self, bandwidth: BandwidthSample | None, stats: CaptureStats) -> None:
        """Refresh all 5 KPI cards from the latest bandwidth sample and capture stats."""
        if bandwidth is not None:
            recv_mb = bandwidth.total_bytes_recv / (1024 * 1024)
            sent_mb = bandwidth.total_bytes_sent / (1024 * 1024)
            self.download_card.update_metric(
                format_throughput(bandwidth.recv_kbps),
                f"Total RX: {recv_mb:,.1f} MB",
                StudioPalette.ACCENT_LIME,
            )
            self.upload_card.update_metric(
                format_throughput(bandwidth.sent_kbps),
                f"Total TX: {sent_mb:,.1f} MB",
                StudioPalette.ACCENT_ORANGE,
            )
        else:
            self.download_card.update_metric("0.0 KB/s", "Inbound throughput", StudioPalette.ACCENT_LIME)
            self.upload_card.update_metric("0.0 KB/s", "Outbound throughput", StudioPalette.ACCENT_ORANGE)

        sock_accent = (
            StudioPalette.ACCENT_ORANGE if stats.close_wait_sockets > 0 else StudioPalette.ACCENT_CYAN
        )
        self.sockets_card.update_metric(
            f"{stats.active_sockets:,}",
            f"CLOSE_WAIT: {stats.close_wait_sockets}",
            sock_accent,
        )

        self.packets_card.update_metric(
            f"{stats.total_packets:,}",
            f"{stats.packets_per_sec:.1f} pkt/s",
            StudioPalette.TEXT_PRIMARY,
        )

        if stats.alert_count > 0:
            self.alerts_card.update_metric(
                f"{stats.alert_count:,}",
                "Inspect Alerts tab",
                StudioPalette.ACCENT_CRIMSON,
            )
        else:
            self.alerts_card.update_metric(
                "0",
                "No active leaks",
                StudioPalette.ACCENT_LIME,
            )
