"""Shared pytest fixtures and binary packet / SocketConnection test factories."""

from __future__ import annotations

import socket
import struct
import tkinter as tk
from typing import Optional

import pytest

from src.models.network_models import ProtocolType, SocketConnection


def build_ipv4_header(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload_len: int,
    ttl: int = 64,
    options: bytes = b"",
) -> bytes:
    """Build a valid IPv4 header with optional IP options (padded to 4-byte boundary)."""
    if len(options) % 4 != 0:
        options = options + b"\x00" * (4 - (len(options) % 4))
    ihl_words = 5 + (len(options) // 4)
    version_ihl = (4 << 4) | ihl_words
    total_length = (ihl_words * 4) + payload_len
    base = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        total_length,
        12345,
        0,
        ttl,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return base + options


def build_tcp_packet(
    src_ip: str = "192.168.1.10",
    dst_ip: str = "142.250.190.46",
    src_port: int = 51500,
    dst_port: int = 443,
    flags: int = 0x12,
    payload: bytes = b"hello",
    ttl: int = 64,
    ip_options: bytes = b"",
) -> bytes:
    """Build a synthetic IPv4+TCP raw packet frame."""
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        1000,
        2000,
        (5 << 4),  # 20-byte TCP header
        flags,
        65535,
        0,
        0,
    )
    tcp_segment = tcp_header + payload
    ip_header = build_ipv4_header(
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=6,
        payload_len=len(tcp_segment),
        ttl=ttl,
        options=ip_options,
    )
    return ip_header + tcp_segment


def build_udp_packet(
    src_ip: str = "192.168.1.10",
    dst_ip: str = "8.8.8.8",
    src_port: int = 54000,
    dst_port: int = 53,
    payload: bytes = b"\xaa\xbb\xcc\xdd",
    ttl: int = 128,
) -> bytes:
    """Build a synthetic IPv4+UDP raw packet frame."""
    udp_len = 8 + len(payload)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    udp_datagram = udp_header + payload
    ip_header = build_ipv4_header(
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=17,
        payload_len=len(udp_datagram),
        ttl=ttl,
    )
    return ip_header + udp_datagram


def build_icmp_packet(
    src_ip: str = "192.168.1.10",
    dst_ip: str = "1.1.1.1",
    icmp_type: int = 8,
    icmp_code: int = 0,
    payload: bytes = b"pingdata",
    ttl: int = 64,
) -> bytes:
    """Build a synthetic IPv4+ICMP raw packet frame."""
    icmp_header = struct.pack("!BBH", icmp_type, icmp_code, 0)
    icmp_msg = icmp_header + payload
    ip_header = build_ipv4_header(
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=1,
        payload_len=len(icmp_msg),
        ttl=ttl,
    )
    return ip_header + icmp_msg


def make_socket_connection(
    pid: int = 1234,
    process_name: str = "app.exe",
    protocol: ProtocolType = ProtocolType.TCP,
    local_ip: str = "127.0.0.1",
    local_port: int = 50000,
    remote_ip: str = "127.0.0.1",
    remote_port: Optional[int] = 8000,
    status: str = "ESTABLISHED",
    is_external: bool = False,
) -> SocketConnection:
    """Create a SocketConnection test instance with sensible defaults."""
    return SocketConnection(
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


@pytest.fixture
def socket_factory():
    """Return the SocketConnection factory helper."""
    return make_socket_connection


@pytest.fixture(scope="session")
def tk_root():
    """Single hidden Tk interpreter for the test session to avoid Windows Tk re-init bugs."""
    root = tk.Tk()
    root.withdraw()
    try:
        yield root
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


@pytest.fixture
def tk_window(tk_root: tk.Tk):
    """Isolated withdrawn Toplevel window destroyed cleanly after each test."""
    win = tk.Toplevel(tk_root)
    win.withdraw()
    try:
        yield win
    finally:
        try:
            if win.winfo_exists():
                win.destroy()
        except tk.TclError:
            pass
