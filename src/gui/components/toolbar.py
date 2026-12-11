"""Top studio action bar with interface selector, capture controls, badge, and exports."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from src.gui.styles import StudioFonts, StudioPalette


class StudioToolbar(tk.Frame):
    """Top studio toolbar grouping Capture, Elevation Status, and Forensic Export actions."""

    def __init__(
        self,
        parent: tk.Widget,
        interfaces: list[tuple[str, str]],
        is_admin: bool,
        on_toggle_capture: Callable[[], None],
        on_toggle_demo: Callable[[], None],
        on_clear_logs: Callable[[], None],
        on_export_connections: Callable[[], None],
        on_export_packets: Callable[[], None],
        on_export_forensic_json: Callable[[], None],
    ) -> None:
        super().__init__(
            parent,
            bg=StudioPalette.BG_SURFACE,
            highlightbackground=StudioPalette.BORDER_GRID,
            highlightthickness=1,
            padx=10,
            pady=8,
        )

        self._interfaces = interfaces or [("Loopback", "127.0.0.1")]
        self._iface_labels = [f"{name} ({ip})" for name, ip in self._interfaces]
        self._label_to_ip = {f"{name} ({ip})": ip for name, ip in self._interfaces}

        # Left group: Capture controls
        capture_group = tk.Frame(self, bg=StudioPalette.BG_SURFACE)
        capture_group.pack(side=tk.LEFT, fill=tk.Y)

        tk.Label(
            capture_group,
            text="Interface:",
            bg=StudioPalette.BG_SURFACE,
            fg=StudioPalette.TEXT_MUTED,
            font=StudioFonts.BODY_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 6))

        self.iface_var = tk.StringVar(value=self._iface_labels[0])
        self.iface_combo = ttk.Combobox(
            capture_group,
            textvariable=self.iface_var,
            values=self._iface_labels,
            state="readonly",
            width=26,
            style="Studio.TCombobox",
        )
        self.iface_combo.pack(side=tk.LEFT, padx=(0, 8))

        self.capture_btn = ttk.Button(
            capture_group,
            text="▶ Start Capture",
            command=on_toggle_capture,
            style="Primary.TButton",
        )
        self.capture_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.demo_btn = ttk.Button(
            capture_group,
            text="🧪 Offline Demo Mode",
            command=on_toggle_demo,
            style="Studio.TButton",
        )
        self.demo_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.clear_btn = ttk.Button(
            capture_group,
            text="🧹 Clear Logs",
            command=on_clear_logs,
            style="Studio.TButton",
        )
        self.clear_btn.pack(side=tk.LEFT, padx=(0, 10))

        # Center elevation badge
        badge_bg = "#1A2E14" if is_admin else "#2F1E12"
        badge_fg = StudioPalette.ACCENT_LIME if is_admin else StudioPalette.ACCENT_ORANGE
        badge_text = "🛡️ ADMIN (RAW SOCKETS)" if is_admin else "🔓 STANDARD (PORT MONITOR)"

        self.elevation_badge = tk.Label(
            self,
            text=badge_text,
            bg=badge_bg,
            fg=badge_fg,
            font=StudioFonts.MONO_BOLD,
            padx=10,
            pady=4,
            highlightbackground=badge_fg,
            highlightthickness=1,
        )
        self.elevation_badge.pack(side=tk.LEFT, padx=(4, 10))

        # Right group: Forensic Exports
        export_group = tk.Frame(self, bg=StudioPalette.BG_SURFACE)
        export_group.pack(side=tk.RIGHT, fill=tk.Y)

        ttk.Button(
            export_group,
            text="📄 Connections CSV",
            command=on_export_connections,
            style="Studio.TButton",
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            export_group,
            text="📦 Packets CSV",
            command=on_export_packets,
            style="Studio.TButton",
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            export_group,
            text="🧾 Forensic Audit JSON",
            command=on_export_forensic_json,
            style="Studio.TButton",
        ).pack(side=tk.LEFT)

    def get_selected_ip(self) -> str:
        """Return the IPv4 address for the currently selected interface."""
        label = self.iface_var.get()
        return self._label_to_ip.get(label, self._interfaces[0][1])

    def set_capturing_state(self, is_capturing: bool) -> None:
        """Toggle Start/Stop Capture button appearance and interface lock."""
        if is_capturing:
            self.capture_btn.configure(text="⏹ Stop Capture", style="Danger.TButton")
            self.iface_combo.configure(state="disabled")
        else:
            self.capture_btn.configure(text="▶ Start Capture", style="Primary.TButton")
            self.iface_combo.configure(state="readonly")

    def set_demo_state(self, is_demo: bool) -> None:
        """Toggle Offline Demo Mode button highlight."""
        if is_demo:
            self.demo_btn.configure(text="⏹ Stop Demo Mode", style="DemoActive.TButton")
        else:
            self.demo_btn.configure(text="🧪 Offline Demo Mode", style="Studio.TButton")
