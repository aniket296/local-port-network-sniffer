"""Deep Sonar-Slate & Phosphor Lime-Orange theme configuration for Tkinter/TTK."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk


class StudioPalette:
    """Project-specific Deep Sonar-Slate & Phosphor Lime-Orange color palette."""

    BG_CANVAS = "#0B1315"       # Deep Sonar-Slate Canvas
    BG_SURFACE = "#132024"      # Elevated Panel / Card Surface
    BG_ELEVATED = "#192A30"     # Hover / Selected Surface
    BORDER_GRID = "#1F3338"     # Radar Grid / Subtle Border
    ACCENT_LIME = "#84CC16"     # Primary Brand Accent / Inbound Traffic
    ACCENT_LIME_HOVER = "#9BE12B"
    ACCENT_ORANGE = "#F97316"   # Secondary Accent / Outbound & Telemetry Alert
    ACCENT_ORANGE_HOVER = "#FB8C3C"
    ACCENT_CYAN = "#38BDF8"     # Protocol Highlight / Info
    ACCENT_CRIMSON = "#EF4444"  # Socket Leak / Critical Badge
    TEXT_PRIMARY = "#F1F5F9"
    TEXT_MUTED = "#94A3B8"
    TEXT_DARK = "#071012"


class StudioFonts:
    """Typography presets pairing Segoe UI with Consolas monospace."""

    UI_FAMILY = "Segoe UI"
    MONO_FAMILY = "Consolas"

    TITLE = (UI_FAMILY, 12, "bold")
    SECTION = (UI_FAMILY, 10, "bold")
    BODY = (UI_FAMILY, 9)
    BODY_BOLD = (UI_FAMILY, 9, "bold")
    SMALL = (UI_FAMILY, 8)
    KPI_LABEL = (UI_FAMILY, 8, "bold")
    KPI_VALUE = (MONO_FAMILY, 16, "bold")
    KPI_SUB = (UI_FAMILY, 8)
    MONO = (MONO_FAMILY, 9)
    MONO_BOLD = (MONO_FAMILY, 9, "bold")
    MONO_SMALL = (MONO_FAMILY, 8)


def apply_sonar_slate_theme(root: tk.Tk) -> ttk.Style:
    """Configure the clam-based Deep Sonar-Slate & Phosphor Lime-Orange ttk theme."""
    root.configure(bg=StudioPalette.BG_CANVAS)

    style = ttk.Style(root)
    style.theme_use("clam")

    # Base frame & label defaults
    style.configure(
        "TFrame",
        background=StudioPalette.BG_CANVAS,
    )
    style.configure(
        "Surface.TFrame",
        background=StudioPalette.BG_SURFACE,
    )
    style.configure(
        "Card.TFrame",
        background=StudioPalette.BG_SURFACE,
        relief="solid",
        borderwidth=1,
    )
    style.configure(
        "TLabel",
        background=StudioPalette.BG_CANVAS,
        foreground=StudioPalette.TEXT_PRIMARY,
        font=StudioFonts.BODY,
    )
    style.configure(
        "Surface.TLabel",
        background=StudioPalette.BG_SURFACE,
        foreground=StudioPalette.TEXT_PRIMARY,
        font=StudioFonts.BODY,
    )
    style.configure(
        "Muted.TLabel",
        background=StudioPalette.BG_SURFACE,
        foreground=StudioPalette.TEXT_MUTED,
        font=StudioFonts.SMALL,
    )
    style.configure(
        "Status.TLabel",
        background=StudioPalette.BG_SURFACE,
        foreground=StudioPalette.TEXT_MUTED,
        font=StudioFonts.MONO_SMALL,
    )

    # Buttons
    style.configure(
        "Studio.TButton",
        background=StudioPalette.BG_ELEVATED,
        foreground=StudioPalette.TEXT_PRIMARY,
        bordercolor=StudioPalette.BORDER_GRID,
        lightcolor=StudioPalette.BORDER_GRID,
        darkcolor=StudioPalette.BORDER_GRID,
        focuscolor=StudioPalette.ACCENT_CYAN,
        padding=(10, 5),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "Studio.TButton",
        background=[("active", "#223840"), ("pressed", StudioPalette.BORDER_GRID)],
        foreground=[("disabled", StudioPalette.TEXT_MUTED)],
    )

    style.configure(
        "Primary.TButton",
        background=StudioPalette.ACCENT_LIME,
        foreground=StudioPalette.TEXT_DARK,
        bordercolor=StudioPalette.ACCENT_LIME,
        lightcolor=StudioPalette.ACCENT_LIME,
        darkcolor=StudioPalette.ACCENT_LIME,
        padding=(12, 5),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "Primary.TButton",
        background=[("active", StudioPalette.ACCENT_LIME_HOVER), ("pressed", "#65A30D")],
        foreground=[("disabled", StudioPalette.BG_SURFACE)],
    )

    style.configure(
        "Danger.TButton",
        background=StudioPalette.ACCENT_CRIMSON,
        foreground=StudioPalette.TEXT_PRIMARY,
        bordercolor=StudioPalette.ACCENT_CRIMSON,
        lightcolor=StudioPalette.ACCENT_CRIMSON,
        darkcolor=StudioPalette.ACCENT_CRIMSON,
        padding=(12, 5),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "Danger.TButton",
        background=[("active", "#F87171"), ("pressed", "#DC2626")],
    )

    style.configure(
        "DemoActive.TButton",
        background=StudioPalette.ACCENT_ORANGE,
        foreground=StudioPalette.TEXT_DARK,
        bordercolor=StudioPalette.ACCENT_ORANGE,
        lightcolor=StudioPalette.ACCENT_ORANGE,
        darkcolor=StudioPalette.ACCENT_ORANGE,
        padding=(10, 5),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "DemoActive.TButton",
        background=[("active", StudioPalette.ACCENT_ORANGE_HOVER)],
    )

    # Combobox & Entry
    style.configure(
        "Studio.TCombobox",
        fieldbackground=StudioPalette.BG_CANVAS,
        background=StudioPalette.BG_ELEVATED,
        foreground=StudioPalette.TEXT_PRIMARY,
        arrowcolor=StudioPalette.ACCENT_LIME,
        bordercolor=StudioPalette.BORDER_GRID,
        lightcolor=StudioPalette.BORDER_GRID,
        darkcolor=StudioPalette.BORDER_GRID,
        padding=(6, 4),
        font=StudioFonts.MONO_SMALL,
    )
    style.map(
        "Studio.TCombobox",
        fieldbackground=[("readonly", StudioPalette.BG_CANVAS)],
        foreground=[("readonly", StudioPalette.TEXT_PRIMARY)],
        selectbackground=[("readonly", StudioPalette.BG_ELEVATED)],
        selectforeground=[("readonly", StudioPalette.ACCENT_LIME)],
    )

    style.configure(
        "Studio.TEntry",
        fieldbackground=StudioPalette.BG_CANVAS,
        foreground=StudioPalette.TEXT_PRIMARY,
        insertcolor=StudioPalette.ACCENT_LIME,
        bordercolor=StudioPalette.BORDER_GRID,
        lightcolor=StudioPalette.BORDER_GRID,
        darkcolor=StudioPalette.BORDER_GRID,
        padding=(6, 4),
        font=StudioFonts.MONO_SMALL,
    )

    # Notebook & Tabs
    style.configure(
        "Studio.TNotebook",
        background=StudioPalette.BG_CANVAS,
        bordercolor=StudioPalette.BORDER_GRID,
        tabmargins=(2, 4, 2, 0),
    )
    style.configure(
        "Studio.TNotebook.Tab",
        background=StudioPalette.BG_SURFACE,
        foreground=StudioPalette.TEXT_MUTED,
        bordercolor=StudioPalette.BORDER_GRID,
        padding=(14, 6),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "Studio.TNotebook.Tab",
        background=[("selected", StudioPalette.BG_ELEVATED), ("active", "#1D3138")],
        foreground=[("selected", StudioPalette.ACCENT_LIME), ("active", StudioPalette.TEXT_PRIMARY)],
    )

    # Treeview
    style.configure(
        "Studio.Treeview",
        background=StudioPalette.BG_CANVAS,
        fieldbackground=StudioPalette.BG_CANVAS,
        foreground=StudioPalette.TEXT_PRIMARY,
        bordercolor=StudioPalette.BORDER_GRID,
        rowheight=24,
        font=StudioFonts.MONO_SMALL,
    )
    style.configure(
        "Studio.Treeview.Heading",
        background=StudioPalette.BG_SURFACE,
        foreground=StudioPalette.ACCENT_CYAN,
        bordercolor=StudioPalette.BORDER_GRID,
        relief="flat",
        padding=(6, 5),
        font=StudioFonts.BODY_BOLD,
    )
    style.map(
        "Studio.Treeview",
        background=[("selected", "#203B42")],
        foreground=[("selected", StudioPalette.TEXT_PRIMARY)],
    )
    style.map(
        "Studio.Treeview.Heading",
        background=[("active", StudioPalette.BG_ELEVATED)],
    )

    # Scrollbars
    style.configure(
        "Studio.Vertical.TScrollbar",
        background=StudioPalette.BG_ELEVATED,
        troughcolor=StudioPalette.BG_CANVAS,
        bordercolor=StudioPalette.BORDER_GRID,
        arrowcolor=StudioPalette.TEXT_MUTED,
    )
    style.configure(
        "Studio.Horizontal.TScrollbar",
        background=StudioPalette.BG_ELEVATED,
        troughcolor=StudioPalette.BG_CANVAS,
        bordercolor=StudioPalette.BORDER_GRID,
        arrowcolor=StudioPalette.TEXT_MUTED,
    )

    # Option database for Combobox dropdown listbox colors
    root.option_add("*TCombobox*Listbox.background", StudioPalette.BG_SURFACE)
    root.option_add("*TCombobox*Listbox.foreground", StudioPalette.TEXT_PRIMARY)
    root.option_add("*TCombobox*Listbox.selectBackground", StudioPalette.BG_ELEVATED)
    root.option_add("*TCombobox*Listbox.selectForeground", StudioPalette.ACCENT_LIME)

    return style
