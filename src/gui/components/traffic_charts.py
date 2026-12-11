"""Pure-Tkinter 60-second rolling bandwidth sparkline and protocol distribution charts."""

from __future__ import annotations

from collections import deque
import tkinter as tk

from src.gui.styles import StudioFonts, StudioPalette
from src.models.network_models import BandwidthSample, CaptureStats


def _format_axis_kbps(value: float) -> str:
    if value >= 1024.0:
        return f"{value / 1024.0:.1f}M"
    if value >= 100.0:
        return f"{value:.0f}K"
    return f"{value:.1f}K"


class TrafficChartsPanel(tk.Frame):
    """Side-by-side pure-Tkinter telemetry charts responsive to resize events."""

    MAX_HISTORY = 60

    def __init__(self, parent: tk.Widget) -> None:
        super().__init__(parent, bg=StudioPalette.BG_CANVAS)

        self.grid_columnconfigure(0, weight=3, uniform="charts")
        self.grid_columnconfigure(1, weight=2, uniform="charts")
        self.grid_rowconfigure(0, weight=1)

        self._recv_history: deque[float] = deque(maxlen=self.MAX_HISTORY)
        self._sent_history: deque[float] = deque(maxlen=self.MAX_HISTORY)
        self._protocol_counts: dict[str, int] = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "OTHER": 0,
        }

        # Left chart card: Live Bandwidth Telemetry (60s Rolling)
        bw_card = tk.Frame(
            self,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        bw_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        bw_header = tk.Frame(bw_card, bg=StudioPalette.BG_SURFACE)
        bw_header.pack(side=tk.TOP, fill=tk.X, pady=(0, 4))

        tk.Label(
            bw_header,
            text="📈 Live Bandwidth Telemetry (60s Rolling)",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_PRIMARY,
            font=StudioFonts.SECTION,
            anchor="w",
        ).pack(side=tk.LEFT)

        legend = tk.Frame(bw_header, bg=StudioPalette.BG_SURFACE)
        legend.pack(side=tk.RIGHT)

        tk.Label(
            legend,
            text="● Download (KB/s)",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.ACCENT_LIME,
            font=StudioFonts.SMALL,
        ).pack(side=tk.LEFT, padx=(0, 10))
        tk.Label(
            legend,
            text="● Upload (KB/s)",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.ACCENT_ORANGE,
            font=StudioFonts.SMALL,
        ).pack(side=tk.LEFT)

        self.bw_canvas = tk.Canvas(
            bw_card,
            bg=StudioPalette.BG_CANVAS,
            height=175,
            highlightthickness=1,
            highlightbackground=StudioPalette.BORDER_GRID,
        )
        self.bw_canvas.pack(fill=tk.BOTH, expand=True)
        self.bw_canvas.bind("<Configure>", lambda _e: self._draw_bandwidth_chart())

        # Right chart card: Protocol Packet Distribution
        proto_card = tk.Frame(
            self,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        proto_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        tk.Label(
            proto_card,
            text="📊 Protocol Packet Distribution",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_PRIMARY,
            font=StudioFonts.SECTION,
            anchor="w",
        ).pack(side=tk.TOP, fill=tk.X, pady=(0, 4))

        self.proto_canvas = tk.Canvas(
            proto_card,
            bg=StudioPalette.BG_CANVAS,
            height=175,
            highlightthickness=1,
            highlightbackground=StudioPalette.BORDER_GRID,
        )
        self.proto_canvas.pack(fill=tk.BOTH, expand=True)
        self.proto_canvas.bind("<Configure>", lambda _e: self._draw_protocol_chart())

    def push_bandwidth(self, sample: BandwidthSample) -> None:
        """Append a bandwidth sample and redraw the sparkline."""
        self._recv_history.append(max(0.0, float(sample.recv_kbps)))
        self._sent_history.append(max(0.0, float(sample.sent_kbps)))
        self._draw_bandwidth_chart()

    def update_protocol_counts(self, stats: CaptureStats) -> None:
        """Update protocol counters and redraw the horizontal distribution bars."""
        self._protocol_counts = {
            "TCP": max(0, int(stats.tcp_packets)),
            "UDP": max(0, int(stats.udp_packets)),
            "ICMP": max(0, int(stats.icmp_packets)),
            "OTHER": max(0, int(stats.other_packets)),
        }
        self._draw_protocol_chart()

    def clear(self) -> None:
        """Clear chart histories and redraw empty state."""
        self._recv_history.clear()
        self._sent_history.clear()
        self._protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
        self.redraw()

    def redraw(self) -> None:
        """Force redraw of both canvases."""
        self._draw_bandwidth_chart()
        self._draw_protocol_chart()

    def _draw_bandwidth_chart(self) -> None:
        canvas = self.bw_canvas
        canvas.delete("all")

        width = max(canvas.winfo_width(), 240)
        height = max(canvas.winfo_height(), 140)

        pad_left = 54
        pad_right = 14
        pad_top = 14
        pad_bottom = 22
        plot_w = max(10, width - pad_left - pad_right)
        plot_h = max(10, height - pad_top - pad_bottom)

        # Determine dynamic Y ceiling (avoid division by zero)
        max_val = 0.0
        if self._recv_history:
            max_val = max(max_val, max(self._recv_history))
        if self._sent_history:
            max_val = max(max_val, max(self._sent_history))
        y_ceiling = max(10.0, max_val * 1.18)

        # Horizontal gridlines + Y labels
        grid_steps = 4
        for step in range(grid_steps + 1):
            frac = step / grid_steps
            y = pad_top + plot_h * (1.0 - frac)
            canvas.create_line(
                pad_left,
                y,
                width - pad_right,
                y,
                fill=StudioPalette.BORDER_GRID,
                dash=(2, 3),
            )
            label_val = y_ceiling * frac
            canvas.create_text(
                pad_left - 6,
                y,
                text=_format_axis_kbps(label_val),
                fill=StudioPalette.TEXT_MUTED,
                font=StudioFonts.MONO_SMALL,
                anchor="e",
            )

        # X-axis baseline labels
        canvas.create_text(
            pad_left,
            height - 8,
            text="-60s",
            fill=StudioPalette.TEXT_MUTED,
            font=StudioFonts.MONO_SMALL,
            anchor="w",
        )
        canvas.create_text(
            width - pad_right,
            height - 8,
            text="Now",
            fill=StudioPalette.TEXT_MUTED,
            font=StudioFonts.MONO_SMALL,
            anchor="e",
        )

        if not self._recv_history:
            canvas.create_text(
                pad_left + plot_w / 2,
                pad_top + plot_h / 2,
                text="Awaiting live bandwidth telemetry...",
                fill=StudioPalette.TEXT_MUTED,
                font=StudioFonts.BODY,
            )
            return

        def _plot_series(values: deque[float], color: str) -> None:
            count = len(values)
            if count == 0:
                return
            coords: list[float] = []
            step_x = plot_w / max(1, self.MAX_HISTORY - 1)
            start_idx = self.MAX_HISTORY - count
            for i, val in enumerate(values):
                x = pad_left + (start_idx + i) * step_x
                norm_y = min(1.0, max(0.0, val / y_ceiling))
                y = pad_top + plot_h * (1.0 - norm_y)
                coords.extend([x, y])

            if len(coords) >= 4:
                canvas.create_line(
                    *coords,
                    fill=color,
                    width=2,
                    smooth=True,
                    splinesteps=8,
                )
            elif len(coords) == 2:
                x0, y0 = coords
                canvas.create_oval(x0 - 3, y0 - 3, x0 + 3, y0 + 3, fill=color, outline="")

            # Highlight latest sample dot
            lx, ly = coords[-2], coords[-1]
            canvas.create_oval(
                lx - 3.5,
                ly - 3.5,
                lx + 3.5,
                ly + 3.5,
                fill=color,
                outline=StudioPalette.BG_CANVAS,
                width=1,
            )

        _plot_series(self._recv_history, StudioPalette.ACCENT_LIME)
        _plot_series(self._sent_history, StudioPalette.ACCENT_ORANGE)

    def _draw_protocol_chart(self) -> None:
        canvas = self.proto_canvas
        canvas.delete("all")

        width = max(canvas.winfo_width(), 220)
        height = max(canvas.winfo_height(), 140)

        rows = [
            ("TCP", self._protocol_counts.get("TCP", 0), StudioPalette.ACCENT_CYAN),
            ("UDP", self._protocol_counts.get("UDP", 0), StudioPalette.ACCENT_LIME),
            ("ICMP", self._protocol_counts.get("ICMP", 0), StudioPalette.ACCENT_ORANGE),
            ("OTHER", self._protocol_counts.get("OTHER", 0), StudioPalette.TEXT_MUTED),
        ]
        total = sum(count for _, count, _ in rows)

        pad_left = 56
        pad_right = 88
        pad_top = 18
        pad_bottom = 14
        bar_area_w = max(20, width - pad_left - pad_right)
        usable_h = max(40, height - pad_top - pad_bottom)
        row_h = usable_h / len(rows)
        bar_h = min(22.0, max(10.0, row_h * 0.48))

        for idx, (label, count, color) in enumerate(rows):
            cy = pad_top + row_h * idx + row_h / 2.0
            y0 = cy - bar_h / 2.0
            y1 = cy + bar_h / 2.0

            # Protocol label
            canvas.create_text(
                pad_left - 8,
                cy,
                text=label,
                fill=StudioPalette.TEXT_PRIMARY,
                font=StudioFonts.MONO_BOLD,
                anchor="e",
            )

            # Background track
            canvas.create_rectangle(
                pad_left,
                y0,
                pad_left + bar_area_w,
                y1,
                fill=StudioPalette.BG_SURFACE,
                outline=StudioPalette.BORDER_GRID,
                width=1,
            )

            pct = (count / total * 100.0) if total > 0 else 0.0
            fill_w = (bar_area_w * (count / total)) if total > 0 else 0.0
            if fill_w > 0:
                canvas.create_rectangle(
                    pad_left,
                    y0,
                    pad_left + max(3.0, fill_w),
                    y1,
                    fill=color,
                    outline="",
                )

            # Count & percentage readout
            canvas.create_text(
                pad_left + bar_area_w + 8,
                cy,
                text=f"{count:,} ({pct:4.1f}%)",
                fill=color if count > 0 else StudioPalette.TEXT_MUTED,
                font=StudioFonts.MONO_SMALL,
                anchor="w",
            )
