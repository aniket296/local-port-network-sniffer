"""Application configuration loader backed by .env and ~/.local_port_sniffer/."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_POLL_INTERVAL_MS = 1000
DEFAULT_MAX_PACKET_BUFFER = 2000
DEFAULT_CLOSE_WAIT_THRESHOLD = 5
DEFAULT_SOCKET_GROWTH_THRESHOLD = 15
DEFAULT_WATCHED_PORTS: frozenset[int] = frozenset({23, 445, 3389, 4444, 6667, 8081})


def get_app_state_dir() -> Path:
    """Return (and create if needed) the per-user state directory ~/.local_port_sniffer/.

    Falls back to the system temp directory if the home directory is not writable.
    """
    state_dir = Path.home() / ".local_port_sniffer"
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        return state_dir
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "local_port_sniffer"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_log_file_path() -> Path:
    """Return the path to the rotating application log file."""
    return get_app_state_dir() / "app.log"


def _parse_int_env(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
        return max(minimum, value)
    except ValueError:
        return default


def _parse_ports_env(name: str, default: frozenset[int]) -> set[int]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return set(default)
    ports: set[int] = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            port = int(token)
            if 1 <= port <= 65535:
                ports.add(port)
        except ValueError:
            continue
    return ports if ports else set(default)


@dataclass(slots=True)
class AppConfig:
    """Typed runtime configuration for the Local Port & Network Traffic Sniffer."""

    app_log_level: str = DEFAULT_LOG_LEVEL
    poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
    max_packet_buffer: int = DEFAULT_MAX_PACKET_BUFFER
    close_wait_leak_threshold: int = DEFAULT_CLOSE_WAIT_THRESHOLD
    socket_growth_spike_threshold: int = DEFAULT_SOCKET_GROWTH_THRESHOLD
    watched_ports: set[int] = field(default_factory=lambda: set(DEFAULT_WATCHED_PORTS))
    state_dir: Path = field(default_factory=get_app_state_dir)
    log_file: Path = field(default_factory=get_log_file_path)


def load_config(env_path: Path | str | None = None) -> AppConfig:
    """Load configuration from optional .env file and environment variables."""
    if env_path is not None:
        load_dotenv(dotenv_path=Path(env_path), override=False)
    else:
        load_dotenv(override=False)

    log_level = (os.getenv("APP_LOG_LEVEL") or DEFAULT_LOG_LEVEL).strip().upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        log_level = DEFAULT_LOG_LEVEL

    state_dir = get_app_state_dir()
    return AppConfig(
        app_log_level=log_level,
        poll_interval_ms=_parse_int_env("POLL_INTERVAL_MS", DEFAULT_POLL_INTERVAL_MS, minimum=250),
        max_packet_buffer=_parse_int_env("MAX_PACKET_BUFFER", DEFAULT_MAX_PACKET_BUFFER, minimum=100),
        close_wait_leak_threshold=_parse_int_env("CLOSE_WAIT_LEAK_THRESHOLD", DEFAULT_CLOSE_WAIT_THRESHOLD, minimum=1),
        socket_growth_spike_threshold=_parse_int_env(
            "SOCKET_GROWTH_SPIKE_THRESHOLD",
            DEFAULT_SOCKET_GROWTH_THRESHOLD,
            minimum=1,
        ),
        watched_ports=_parse_ports_env("WATCHED_PORTS", DEFAULT_WATCHED_PORTS),
        state_dir=state_dir,
        log_file=state_dir / "app.log",
    )
