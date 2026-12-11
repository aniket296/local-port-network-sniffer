"""Real-time psutil process-to-port mapper and rolling bandwidth throughput sampler."""

from __future__ import annotations

import socket
import time
from datetime import datetime
from typing import Optional

import psutil

from src.models.network_models import BandwidthSample, ProtocolType, SocketConnection
from src.utils.logger import get_logger
from src.utils.privileges import is_private_or_loopback_ip


def _map_socket_protocol(sock_type: int) -> ProtocolType:
    if sock_type == socket.SOCK_STREAM:
        return ProtocolType.TCP
    if sock_type == socket.SOCK_DGRAM:
        return ProtocolType.UDP
    return ProtocolType.OTHER


class PortAndBandwidthMonitor:
    """Monitors active local TCP/UDP sockets mapped to PIDs and samples KB/s throughput."""

    def __init__(self) -> None:
        self._pid_name_cache: dict[int, str] = {}
        self._last_io_time: Optional[float] = None
        self._last_bytes_recv: Optional[int] = None
        self._last_bytes_sent: Optional[int] = None
        self._logger = get_logger()

    def _resolve_process_name(self, pid: Optional[int]) -> str:
        if pid is None or pid <= 0:
            return "System / Idle"
        cached = self._pid_name_cache.get(pid)
        if cached is not None:
            return cached
        try:
            name = psutil.Process(pid).name()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            name = "System / Protected"
        except Exception:
            name = "System / Protected"
        self._pid_name_cache[pid] = name
        return name

    def clear_pid_cache(self) -> None:
        """Clear cached PID-to-process-name mappings."""
        self._pid_name_cache.clear()

    def snapshot_connections(self) -> list[SocketConnection]:
        """Return a sorted snapshot of active IPv4/IPv6 TCP and UDP socket connections."""
        results: list[SocketConnection] = []
        active_pids: set[int] = set()

        try:
            raw_connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as exc:
            self._logger.warning("Limited socket visibility via psutil: %s", exc)
            return results
        except Exception as exc:
            self._logger.warning("Failed to query psutil.net_connections: %s", exc)
            return results

        for conn in raw_connections:
            pid = conn.pid if conn.pid is not None else 0
            if pid > 0:
                active_pids.add(pid)
            process_name = self._resolve_process_name(conn.pid)
            protocol = _map_socket_protocol(conn.type)

            local_ip = conn.laddr.ip if conn.laddr else "0.0.0.0"
            local_port = int(conn.laddr.port) if conn.laddr else 0

            if conn.raddr:
                remote_ip = conn.raddr.ip
                remote_port: Optional[int] = int(conn.raddr.port)
                is_external = not is_private_or_loopback_ip(remote_ip)
            else:
                remote_ip = ""
                remote_port = None
                is_external = False

            status = conn.status if conn.status else "NONE"
            results.append(
                SocketConnection(
                    pid=pid,
                    process_name=process_name,
                    protocol=protocol,
                    local_ip=local_ip,
                    local_port=local_port,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    status=status,
                    is_external=is_external,
                )
            )

        # Prune stale PIDs from cache to keep memory bounded
        if len(self._pid_name_cache) > 512:
            self._pid_name_cache = {
                k: v for k, v in self._pid_name_cache.items() if k in active_pids
            }

        # Prioritize CLOSE_WAIT, then EXTERNAL, then ESTABLISHED, then port order
        def _sort_key(c: SocketConnection) -> tuple[int, int, str, int]:
            cw_rank = 0 if c.status == "CLOSE_WAIT" else 1
            ext_rank = 0 if c.is_external else 1
            return (cw_rank, ext_rank, c.process_name.lower(), c.local_port)

        results.sort(key=_sort_key)
        return results

    def sample_bandwidth(self) -> BandwidthSample:
        """Sample instantaneous download and upload throughput in KB/s."""
        now_mono = time.monotonic()
        timestamp = datetime.now().strftime("%H:%M:%S")

        try:
            counters = psutil.net_io_counters()
            bytes_recv = int(counters.bytes_recv)
            bytes_sent = int(counters.bytes_sent)
        except Exception:
            bytes_recv = self._last_bytes_recv or 0
            bytes_sent = self._last_bytes_sent or 0

        if (
            self._last_io_time is None
            or self._last_bytes_recv is None
            or self._last_bytes_sent is None
        ):
            self._last_io_time = now_mono
            self._last_bytes_recv = bytes_recv
            self._last_bytes_sent = bytes_sent
            return BandwidthSample(
                timestamp=timestamp,
                recv_kbps=0.0,
                sent_kbps=0.0,
                total_bytes_recv=bytes_recv,
                total_bytes_sent=bytes_sent,
            )

        elapsed = max(0.05, now_mono - self._last_io_time)
        delta_recv = max(0, bytes_recv - self._last_bytes_recv)
        delta_sent = max(0, bytes_sent - self._last_bytes_sent)

        recv_kbps = max(0.0, (delta_recv / 1024.0) / elapsed)
        sent_kbps = max(0.0, (delta_sent / 1024.0) / elapsed)

        self._last_io_time = now_mono
        self._last_bytes_recv = bytes_recv
        self._last_bytes_sent = bytes_sent

        return BandwidthSample(
            timestamp=timestamp,
            recv_kbps=recv_kbps,
            sent_kbps=sent_kbps,
            total_bytes_recv=bytes_recv,
            total_bytes_sent=bytes_sent,
        )
