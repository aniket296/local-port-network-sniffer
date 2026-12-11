<div align="center">

# 📡 Local Port & Network Traffic Sniffer

**A 100% Offline Windows 10/11 Network Diagnostics Studio for Raw IPv4 Packet Inspection, PID-to-Port Mapping, Socket Leak Detection & Forensic Audits**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0B1315?style=for-the-badge&logo=windows&logoColor=84CC16)](https://github.com/aniket296/local-port-network-sniffer)
[![Python](https://img.shields.io/badge/Python-3.11%2B-132024?style=for-the-badge&logo=python&logoColor=38BDF8)](https://www.python.org/)
[![Raw Sockets](https://img.shields.io/badge/Capture-Raw%20Sockets%20SIO__RCVALL-132024?style=for-the-badge&logoColor=F97316)](#windows-privileges-note)
[![Offline](https://img.shields.io/badge/Privacy-100%25%20Offline%20Audit-132024?style=for-the-badge&logoColor=84CC16)](#why-this-exists)
[![Packaging](https://img.shields.io/badge/Dist-PyInstaller%20%26%20Inno%20Setup-132024?style=for-the-badge&logoColor=38BDF8)](#quickstart-guide)
[![License](https://img.shields.io/badge/License-MIT-132024?style=for-the-badge&logoColor=F1F5F9)](LICENSE)

</div>

---

## 🎯 Why This Exists (Real-World Impact)

Backend services silently leak sockets until ephemeral ports exhaust. Background updaters and third-party binaries quietly open outbound connections on non-standard ports. Heavy packet analyzers like Wireshark require kernel drivers (`Npcap`), steep filter syntax, and still don't map active sockets directly to Windows PIDs and `CLOSE_WAIT` leak heuristics out of the box.

**Local Port & Network Traffic Sniffer** gives network administrators, backend developers, and security-conscious Windows power users a **zero-cloud, zero-driver, 100% offline** desktop studio to:

- **Pinpoint `CLOSE_WAIT` socket leaks** before a microservice or local API worker exhausts OS file descriptors.
- **Map every active TCP/UDP port to its exact PID and executable** in real time.
- **Inspect raw IPv4, TCP (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), UDP, and ICMP headers** directly through Windows `SIO_RCVALL` raw sockets.
- **Catch unauthorized outbound telemetry & watched-port traffic** with high-signal, deduplicated anomaly alerts.
- **Export forensic CSV and JSON audit snapshots** for incident response or bug reports.

---

## ✨ Key Features

- **Dual-Mode Capture Engine (Graceful Non-Admin Fallback):**
  - **Administrator Mode:** Opens `AF_INET` / `SOCK_RAW` sockets with `SIO_RCVALL` promiscuous capture on the selected local IPv4 interface and decodes raw IPv4/TCP/UDP/ICMP headers using pure-Python `struct.unpack`.
  - **Standard User Mode:** Never crashes—gracefully degrades to live `psutil` PID-to-port mapping, rolling KB/s bandwidth monitoring, and automated anomaly detection with a clear status notice.
- **Automated Socket Leak & External Telemetry Anomaly Detector:**
  - `CLOSE_WAIT_LEAK` (`CRITICAL`): Flags any PID holding lingering `CLOSE_WAIT` sockets at or above `CLOSE_WAIT_LEAK_THRESHOLD`.
  - `SOCKET_GROWTH_SPIKE` (`WARNING`): Tracks per-PID baselines and alerts when open sockets surge by `SOCKET_GROWTH_SPIKE_THRESHOLD` or more.
  - `WATCHED_PORT` (`CRITICAL`): Flags active local or remote traffic on configured high-risk ports (e.g., `23, 445, 3389, 4444, 6667, 8081`).
  - `EXTERNAL_TELEMETRY` (`WARNING` / `INFO`): Flags newly established outbound public-IP connections on non-standard ports or from background processes, with built-in alert deduplication.
- **Pure-Tkinter Live Telemetry Charts (Deep Sonar-Slate Theme):**
  - **60-Second Rolling Bandwidth Sparkline:** Smooth dual-line Download (`#84CC16` Phosphor Lime) vs. Upload (`#F97316` Signal Orange) chart with auto-scaling Y-axis gridlines.
  - **Protocol Distribution Bars:** Real-time counts and percentage shares across `TCP`, `UDP`, `ICMP`, and `OTHER`.
- **Multi-Field Search & Filtering Across 3 Tabbed Views:**
  - Filter by Process Name, PID, IP, or Port + `Protocol` (`All`, `TCP`, `UDP`, `ICMP`) + `State / Scope` (`All`, `ESTABLISHED`, `LISTEN`, `CLOSE_WAIT`, `External Only`).
- **Offline Demo Traffic & Leak Simulator:**
  - Toggle `🧪 Offline Demo Mode` anytime (even without Admin privileges) to watch simulated local services, a progressive `CLOSE_WAIT` leak (`leaky_worker.exe`), and unauthorized outbound telemetry (`telemetry_agent.exe`) flow through the live charts, tables, and alert engine.
- **One-Click Forensic Exports:**
  - Export **Connections CSV**, **Packets CSV**, and a complete **Forensic Audit JSON** snapshot.

---

## 🛡️ Windows Privileges Note

| Mode | How to Launch | What Works |
| :--- | :--- | :--- |
| **🔓 Standard User Mode** | Double-click `run_local.bat` or `LocalPortSniffer.exe` | Live PID-to-port mapping (`psutil`), rolling Download/Upload KB/s sparkline, all 4 socket leak & telemetry anomaly rules, Offline Demo Mode, and all CSV/JSON exports. |
| **🛡️ Administrator Mode** | Right-click `LocalPortSniffer.exe` (or terminal) → **Run as Administrator** | Everything above **plus** full Windows `SIO_RCVALL` raw IPv4 socket packet capture (`TCP` flags, `UDP`, `ICMP`, `TTL`, byte lengths, and live `pkt/s`). |

---

## 🏗️ Visual Architecture

```text
local-port-network-sniffer/
├── .env.example                 # Configurable thresholds, poll interval & watched ports
├── pyproject.toml               # Project metadata, runtime & dev dependencies
├── requirements.txt             # Core runtime dependencies (psutil, Pillow, python-dotenv)
├── run_local.bat                # One-click Windows local source launcher
├── build_windows.spec           # PyInstaller standalone .exe specification
├── assets/
│   └── app_icon.ico             # Multi-resolution Sonar-Slate & Lime radar icon
├── installer/
│   └── setup.iss                # Inno Setup 6 Windows Installer script
├── scripts/
│   ├── generate_icon.py         # Programmatic Pillow icon generator
│   ├── build_exe.bat            # pytest + icon + PyInstaller build pipeline
│   └── build_installer.bat      # build_exe.bat + Inno Setup compiler with graceful fallback
├── src/
│   ├── main.py                  # High-DPI entry point & logger initialization
│   ├── core/
│   │   ├── raw_sniffer.py       # Binary IPv4/TCP/UDP/ICMP decoder + SIO_RCVALL sniffer
│   │   ├── port_monitor.py      # psutil PID-to-port mapper & KB/s bandwidth sampler
│   │   ├── anomaly_detector.py  # CLOSE_WAIT leak, growth spike, watched port & telemetry rules
│   │   ├── demo_traffic.py      # Offline synthetic traffic & progressive leak simulator
│   │   └── log_exporter.py      # UTF-8-SIG CSV & Forensic Audit JSON exporters
│   ├── gui/
│   │   ├── app.py               # Threaded capture coordinator & main studio shell
│   │   ├── styles.py            # Deep Sonar-Slate & Phosphor Lime-Orange TTK theme
│   │   └── components/
│   │       ├── toolbar.py       # Interface selector, capture/demo controls, badge & exports
│   │       ├── kpi_strip.py     # 5 elevated live telemetry KPI cards
│   │       ├── traffic_charts.py# Pure-Tkinter 60s sparkline & protocol distribution bars
│   │       └── traffic_tables.py# Filter bar + 3-tab Ports, Packets & Alerts Treeviews
│   ├── models/
│   │   └── network_models.py    # Dataclasses: PacketRecord, SocketConnection, AnomalyAlert...
│   └── utils/
│       ├── config.py            # .env loader & ~/.local_port_sniffer/ state management
│       ├── privileges.py        # Windows admin check, IPv4 interface list & IP classifier
│       └── logger.py            # Rotating file logger & thread-safe UI queue handler
└── tests/
    ├── conftest.py              # Binary packet & SocketConnection test factories
    ├── test_packet_parser.py    # IPv4/TCP/UDP/ICMP & malformed frame tests
    ├── test_port_monitor_and_anomalies.py  # IP classifier, bandwidth & 4 anomaly rule tests
    └── test_exporters_and_demo.py          # Demo simulator & CSV/JSON export tests
```

---

## 🚀 Quickstart Guide

### Option 1: Windows Installer (`LocalPortSniffer_Setup.exe`)
1. Download `LocalPortSniffer_Setup.exe` from the **GitHub Releases** page (or compile it locally via Option 4).
2. Run the installer to add Start Menu & optional Desktop shortcuts.
3. Launch **Local Port & Network Traffic Sniffer** (use **Run as Administrator** for raw IPv4 packet capture).

### Option 2: One-Click Local Source Launcher (`run_local.bat`)
```bat
git clone https://github.com/aniket296/local-port-network-sniffer.git
cd local-port-network-sniffer
run_local.bat
```
`run_local.bat` automatically creates `.venv`, installs `requirements.txt`, generates `assets\app_icon.ico` if missing, and launches the studio.

### Option 3: Developer Terminal Setup
```powershell
git clone https://github.com/aniket296/local-port-network-sniffer.git
cd local-port-network-sniffer
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m src.main
```
*(Optional: copy `.env.example` to `.env` to customize `POLL_INTERVAL_MS`, `MAX_PACKET_BUFFER`, `CLOSE_WAIT_LEAK_THRESHOLD`, `SOCKET_GROWTH_SPIKE_THRESHOLD`, or `WATCHED_PORTS`.)*

### Option 4: Rebuilding the Standalone `.exe` & Windows Installer
```bat
:: Build standalone dist\LocalPortSniffer.exe (runs pytest first)
scripts\build_exe.bat

:: Build both dist\LocalPortSniffer.exe and dist_installer\LocalPortSniffer_Setup.exe (requires Inno Setup 6)
scripts\build_installer.bat
```

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Language & Runtime** | Python 3.11+ (Windows 10/11) |
| **Packet Capture & Decoding** | Standard Library `socket` (`SIO_RCVALL`), `struct.unpack`, `ipaddress` |
| **Process & Bandwidth Telemetry** | `psutil` |
| **Native Desktop GUI & Charts** | `tkinter` / `ttk` (`clam` theme + custom `tk.Canvas` charts) |
| **Icon Generation** | `Pillow` (`PIL.ImageDraw`) |
| **Configuration & Logging** | `python-dotenv`, `logging.handlers.RotatingFileHandler` |
| **Testing & Distribution** | `pytest`, `PyInstaller`, `Inno Setup 6` |

---

## 🧪 Running the Test Suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 📄 License

Distributed under the **MIT License**.
