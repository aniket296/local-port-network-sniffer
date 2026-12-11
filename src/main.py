"""Application entry point with Windows High-DPI awareness."""

from __future__ import annotations

import ctypes
import platform
import tkinter as tk

from src.gui.app import NetworkSnifferApp
from src.utils.config import load_config
from src.utils.logger import setup_logger


def enable_high_dpi() -> None:
    """Enable Windows Per-Monitor / System High-DPI awareness before creating Tk."""
    if platform.system().lower() != "windows":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    """Initialize configuration, logging, High-DPI shell, and start the Tk event loop."""
    enable_high_dpi()
    config = load_config()
    setup_logger(log_level=config.app_log_level, log_file=config.log_file)

    root = tk.Tk()
    NetworkSnifferApp(root, config=config)
    root.mainloop()


if __name__ == "__main__":
    main()
