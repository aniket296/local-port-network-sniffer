"""Offline synthetic traffic, socket leak, and external telemetry simulator."""

from __future__ import annotations

import math
import random
from datetime import datetime
from typing import Optional

from src.models.network_models import (
    BandwidthSample,
    PacketRecord,
    ProtocolType,
    SocketConnection,
)


class DemoTrafficSimulator:
    """Generates realistic synthetic sockets, packet bursts, and bandwidth telemetry offline."""

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = random.Random(seed)
        self._tick: int = 0
        self._packet_id: int = 0
        self._total_recv: int = 4_200_000
        self._total_sent: int = 1_650_000

    @property
    def tick_count(self) -> int:
        """Return the number of simulated ticks generated so far."""
        return self._tick

    def reset(self) -> None:
        """Reset simulation progression back to tick 0."""
        self._tick = 0
        self._packet_id = 0
        self._total_recv = 4_200_000
        self._total_sent = 1_650_000

    def generate_tick(
        self,
    ) -> tuple[list[SocketConnection], list[PacketRecord], BandwidthSample]:
        """Advance simulation by one tick and return (connections, packets, bandwidth)."""
        self._tick += 1
        now_time = datetime.now().strftime("%H:%M:%S")
        now_ms = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        connections: list[SocketConnection] = [
            SocketConnection(
                pid=4120,
                process_name="python.exe",
                protocol=ProtocolType.TCP,
                local_ip="127.0.0.1",
                local_port=8000,
                remote_ip="",
                remote_port=None,
                status="LISTEN",
                is_external=False,
            ),
            SocketConnection(
                pid=4120,
                process_name="python.exe",
                protocol=ProtocolType.TCP,
                local_ip="127.0.0.1",
                local_port=51204,
                remote_ip="127.0.0.1",
                remote_port=5432,
                status="ESTABLISHED",
                is_external=False,
            ),
            SocketConnection(
                pid=3288,
                process_name="postgres.exe",
                protocol=ProtocolType.TCP,
                local_ip="127.0.0.1",
                local_port=5432,
                remote_ip="",
                remote_port=None,
                status="LISTEN",
                is_external=False,
            ),
            SocketConnection(
                pid=6892,
                process_name="chrome.exe",
                protocol=ProtocolType.TCP,
                local_ip="192.168.1.42",
                local_port=52410,
                remote_ip="142.250.190.46",
                remote_port=443,
                status="ESTABLISHED",
                is_external=True,
            ),
            SocketConnection(
                pid=6892,
                process_name="chrome.exe",
                protocol=ProtocolType.UDP,
                local_ip="192.168.1.42",
                local_port=53512,
                remote_ip="8.8.8.8",
                remote_port=53,
                status="NONE",
                is_external=True,
            ),
        ]

        # Progressively leaking microservice: starts with 1 ESTABLISHED socket,
        # accumulates CLOSE_WAIT sockets each tick until triggering CLOSE_WAIT_LEAK & growth spikes.
        connections.append(
            SocketConnection(
                pid=7744,
                process_name="leaky_worker.exe",
                protocol=ProtocolType.TCP,
                local_ip="127.0.0.1",
                local_port=56000,
                remote_ip="127.0.0.1",
                remote_port=8000,
                status="ESTABLISHED",
                is_external=False,
            )
        )
        leaked_cw_count = min(18, max(0, self._tick))
        for idx in range(leaked_cw_count):
            connections.append(
                SocketConnection(
                    pid=7744,
                    process_name="leaky_worker.exe",
                    protocol=ProtocolType.TCP,
                    local_ip="127.0.0.1",
                    local_port=56100 + idx,
                    remote_ip="127.0.0.1",
                    remote_port=8000,
                    status="CLOSE_WAIT",
                    is_external=False,
                )
            )

        # Unauthorized background telemetry process appearing from tick 2 onward
        if self._tick >= 2:
            connections.append(
                SocketConnection(
                    pid=9104,
                    process_name="telemetry_agent.exe",
                    protocol=ProtocolType.TCP,
                    local_ip="192.168.1.42",
                    local_port=60444,
                    remote_ip="198.51.100.77",
                    remote_port=4444,
                    status="ESTABLISHED",
                    is_external=True,
                )
            )
        if self._tick >= 4:
            connections.append(
                SocketConnection(
                    pid=9104,
                    process_name="telemetry_agent.exe",
                    protocol=ProtocolType.TCP,
                    local_ip="192.168.1.42",
                    local_port=60843,
                    remote_ip="203.0.113.91",
                    remote_port=8443,
                    status="ESTABLISHED",
                    is_external=True,
                )
            )

        # Generate synthetic packet burst (TCP, UDP, ICMP)
        packets: list[PacketRecord] = []
        burst_count = self._rng.randint(5, 9)
        for _ in range(burst_count):
            self._packet_id += 1
            roll = self._rng.random()
            if roll < 0.65:
                flags = self._rng.choice(["SYN", "SYN,ACK", "ACK", "PSH,ACK", "FIN,ACK"])
                src_port = self._rng.randint(49152, 62000)
                dst_port = self._rng.choice([443, 8000, 5432, 4444, 8443])
                dst_ip = "127.0.0.1" if dst_port in (8000, 5432) else (
                    "198.51.100.77" if dst_port == 4444 else "142.250.190.46"
                )
                length = self._rng.randint(54, 1460)
                packets.append(
                    PacketRecord(
                        packet_id=self._packet_id,
                        timestamp=now_ms,
                        protocol=ProtocolType.TCP,
                        src_ip="192.168.1.42" if dst_ip != "127.0.0.1" else "127.0.0.1",
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        length_bytes=length,
                        ttl=self._rng.choice([64, 118, 128]),
                        tcp_flags=flags,
                        info=f"{src_port} -> {dst_port} [{flags}] Len={max(0, length - 40)}",
                    )
                )
            elif roll < 0.90:
                src_port = self._rng.randint(50000, 61000)
                length = self._rng.randint(68, 220)
                packets.append(
                    PacketRecord(
                        packet_id=self._packet_id,
                        timestamp=now_ms,
                        protocol=ProtocolType.UDP,
                        src_ip="192.168.1.42",
                        src_port=src_port,
                        dst_ip="8.8.8.8",
                        dst_port=53,
                        length_bytes=length,
                        ttl=128,
                        tcp_flags="",
                        info=f"{src_port} -> 53 UDP Len={max(0, length - 28)} (DNS query)",
                    )
                )
            else:
                icmp_label = self._rng.choice(["Echo Request", "Echo Reply"])
                packets.append(
                    PacketRecord(
                        packet_id=self._packet_id,
                        timestamp=now_ms,
                        protocol=ProtocolType.ICMP,
                        src_ip="192.168.1.42",
                        src_port=None,
                        dst_ip="1.1.1.1",
                        dst_port=None,
                        length_bytes=60,
                        ttl=64,
                        tcp_flags="",
                        info=f"ICMP {icmp_label} (type={'8' if 'Request' in icmp_label else '0'}, code=0)",
                    )
                )

        # Smooth oscillating bandwidth curve with mild realistic jitter
        wave = math.sin(self._tick * 0.45)
        recv_kbps = max(8.0, 145.0 + 75.0 * wave + self._rng.uniform(-14.0, 22.0))
        sent_kbps = max(4.0, 48.0 + 26.0 * math.cos(self._tick * 0.35) + self._rng.uniform(-6.0, 11.0))

        self._total_recv += int(recv_kbps * 1024)
        self._total_sent += int(sent_kbps * 1024)

        bandwidth = BandwidthSample(
            timestamp=now_time,
            recv_kbps=round(recv_kbps, 2),
            sent_kbps=round(sent_kbps, 2),
            total_bytes_recv=self._total_recv,
            total_bytes_sent=self._total_sent,
        )
        return connections, packets, bandwidth
