"""Main studio window shell for Local Port & Network Traffic Sniffer."""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path
from typing import Optional

from src.gui.components.kpi_strip import KpiStrip
from src.gui.components.toolbar import StudioToolbar
from src.gui.styles import StudioFonts, StudioPalette, apply_sonar_slate_theme
from src.models.network_models import CaptureStats
from src.utils.config import AppConfig, load_config
from src.utils.privileges import is_windows_admin, list_local_ipv4_interfaces


def resolve_asset_path(relative_path: str) -> Path:
    """Resolve an asset path cleanly both in dev mode and inside a PyInstaller bundle."""
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent.parent))
    return base_dir / relative_path


class NetworkSnifferApp:
    """High-DPI native Windows network diagnostics studio shell."""

    def __init__(self, root: tk.Tk, config: Optional[AppConfig] = None) -> None:
        self.root = root
        self.config = config or load_config()
        self.is_admin = is_windows_admin()
        self.interfaces = list_local_ipv4_interfaces()
        self.stats = CaptureStats()

        self.root.title("Local Port & Network Traffic Sniffer — Network Diagnostics Studio")
        self.root.geometry("1360x840")
        self.root.minsize(1120, 700)

        apply_sonar_slate_theme(self.root)
        self._apply_window_icon()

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

        # Status bar
        status_frame = tk.Frame(
            self.root,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=4,
        )
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)

        self.status_var = tk.StringVar(
            value="Ready — Select a local IPv4 interface and click Start Capture, or launch Offline Demo Mode."
        )
        self.status_label = tk.Label(
            status_frame,
            textvariable=self.status_var,
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.MONO_SMALL,
            anchor="w",
        )
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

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

    def toggle_capture(self) -> None:
        """Placeholder action wired in Sub-Phase 3.4."""
        self.set_status("Capture coordinator initializing...")

    def toggle_demo_mode(self) -> None:
        """Placeholder action wired in Sub-Phase 3.4."""
        self.set_status("Offline demo mode initializing...")

    def clear_logs(self) -> None:
        """Reset displayed KPI counters."""
        self.stats = CaptureStats()
        self.kpi_strip.update_metrics(None, self.stats)
        self.set_status("Cleared telemetry counters.")

    def export_connections(self) -> None:
        """Export connections callback wired in Sub-Phase 3.4."""
        self.set_status("Export connections requested.")

    def export_packets(self) -> None:
        """Export packets callback wired in Sub-Phase 3.4."""
        self.set_status("Export packets requested.")

    def export_forensic_audit(self) -> None:
        """Export forensic audit JSON callback wired in Sub-Phase 3.4."""
        self.set_status("Export forensic audit JSON requested.")
