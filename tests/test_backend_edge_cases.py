"""Deep edge-case unit tests for raw_sniffer, port_monitor, anomaly_detector, and privileges."""

from __future__ import annotations

import socket
import struct
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import psutil
import pytest

from src.core.anomaly_detector import NetworkAnomalyDetector
from src.core.port_monitor import PortAndBandwidthMonitor
from src.core.raw_sniffer import RawSocketSniffer, parse_ipv4_packet
from src.models.network_models import AlertSeverity, PacketRecord, ProtocolType
from src.utils.privileges import is_private_or_loopback_ip
from tests.conftest import (
    build_icmp_packet,
    build_ipv4_header,
    build_tcp_packet,
    build_udp_packet,
)


# ---------------------------------------------------------------------------
# 1.1 Binary Packet Parser & Raw Socket Fallback Edge Cases
# ---------------------------------------------------------------------------


def test_parse_malformed_and_truncated_frames_never_crash() -> None:
    # Empty and sub-20-byte IPv4 header
    assert parse_ipv4_packet(b"", packet_id=1) is None
    assert parse_ipv4_packet(b"\x45\x00\x00\x14\x00\x00\x00\x00\x40\x06", packet_id=2) is None

    # Corrupt IHL < 5 (e.g., version=4, IHL=3 => 12 bytes)
    corrupt_ihl_low = struct.pack(
        "!BBHHHBBH4s4s",
        0x43,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    ) + (b"\x00" * 20)
    assert parse_ipv4_packet(corrupt_ihl_low, packet_id=3) is None

    # Corrupt IHL > len(raw_bytes) (version=4, IHL=15 => 60 bytes, only 20 bytes provided)
    corrupt_ihl_high = struct.pack(
        "!BBHHHBBH4s4s",
        0x4F,
        0,
        60,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    )
    assert parse_ipv4_packet(corrupt_ihl_high, packet_id=4) is None

    # Truncated TCP (< 20 bytes after IPv4 header)
    trunc_tcp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=6, payload_len=19) + (b"\x00" * 19)
    assert parse_ipv4_packet(trunc_tcp, packet_id=5) is None

    # Truncated UDP (< 8 bytes after IPv4 header)
    trunc_udp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=17, payload_len=7) + (b"\x00" * 7)
    assert parse_ipv4_packet(trunc_udp, packet_id=6) is None

    # Truncated ICMP (< 4 bytes after IPv4 header)
    trunc_icmp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=1, payload_len=3) + (b"\x00" * 3)
    assert parse_ipv4_packet(trunc_icmp, packet_id=7) is None


def test_parse_ipv4_options_ihl6_and_protocol_variants() -> None:
    ip_opts_4b = b"\x01\x01\x01\x01"  # IHL = 6 (24-byte IPv4 header)

    # TCP with SYN,ACK,PSH,URG
    tcp_raw = build_tcp_packet(
        src_ip="10.20.30.40",
        dst_ip="8.8.4.4",
        src_port=49152,
        dst_port=8443,
        flags=0x02 | 0x10 | 0x08 | 0x20,
        payload=b"payload-1234",
        ttl=57,
        ip_options=ip_opts_4b,
    )
    tcp_pkt = parse_ipv4_packet(tcp_raw, packet_id=101)
    assert tcp_pkt is not None
    assert tcp_pkt.protocol == ProtocolType.TCP
    assert tcp_pkt.src_port == 49152
    assert tcp_pkt.dst_port == 8443
    assert tcp_pkt.ttl == 57
    assert tcp_pkt.tcp_flags == "SYN,ACK,PSH,URG"
    assert tcp_pkt.length_bytes == len(tcp_raw)

    # UDP with IHL=6
    udp_payload = b"hello-udp"
    udp_datagram = struct.pack("!HHHH", 53000, 53, 8 + len(udp_payload), 0) + udp_payload
    udp_raw = build_ipv4_header(
        "192.168.10.5", "1.1.1.1", proto=17, payload_len=len(udp_datagram), ttl=120, options=ip_opts_4b
    ) + udp_datagram
    udp_pkt = parse_ipv4_packet(udp_raw, packet_id=102)
    assert udp_pkt is not None
    assert udp_pkt.protocol == ProtocolType.UDP
    assert udp_pkt.src_port == 53000
    assert udp_pkt.dst_port == 53
    assert udp_pkt.ttl == 120
    assert udp_pkt.length_bytes == len(udp_raw)

    # ICMP variants: Echo Request (8), Echo Reply (0), Destination Unreachable (3)
    for icmp_type, expected_label in [(8, "Echo Request"), (0, "Echo Reply"), (3, "Dest Unreachable")]:
        icmp_msg = struct.pack("!BBH", icmp_type, 0, 0) + b"abcd"
        icmp_raw = build_ipv4_header(
            "10.0.0.1", "10.0.0.2", proto=1, payload_len=len(icmp_msg), ttl=64, options=ip_opts_4b
        ) + icmp_msg
        icmp_pkt = parse_ipv4_packet(icmp_raw, packet_id=103)
        assert icmp_pkt is not None
        assert icmp_pkt.protocol == ProtocolType.ICMP
        assert expected_label in icmp_pkt.info

    # Unknown IPv4 protocol 47 (GRE) -> ProtocolType.OTHER
    gre_payload = b"\x00\x00\x08\x00\xde\xad\xbe\xef"
    gre_raw = build_ipv4_header(
        "10.0.0.1", "10.0.0.9", proto=47, payload_len=len(gre_payload), ttl=48, options=ip_opts_4b
    ) + gre_payload
    gre_pkt = parse_ipv4_packet(gre_raw, packet_id=104)
    assert gre_pkt is not None
    assert gre_pkt.protocol == ProtocolType.OTHER
    assert gre_pkt.ttl == 48
    assert "47" in gre_pkt.info


def test_raw_sniffer_graceful_permission_error_and_oserror_fallback(monkeypatch) -> None:
    # Case 1: PermissionError on bind()
    mock_sock_perm = MagicMock()
    mock_sock_perm.bind.side_effect = PermissionError("Access is denied")
    monkeypatch.setattr("src.core.raw_sniffer.socket.socket", lambda *a, **kw: mock_sock_perm)

    sniffer = RawSocketSniffer("127.0.0.1", on_packet=lambda _p: None)
    ok, msg = sniffer.start()
    assert ok is False
    assert "Administrator" in msg
    assert sniffer.is_running is False
    mock_sock_perm.close.assert_called_once()
    # Idempotent stop
    sniffer.stop()
    sniffer.stop()

    # Case 2: OSError on ioctl(SIO_RCVALL, ...)
    mock_sock_os = MagicMock()
    mock_sock_os.ioctl.side_effect = OSError("WSAEINVAL on loopback")
    monkeypatch.setattr("src.core.raw_sniffer.socket.socket", lambda *a, **kw: mock_sock_os)

    sniffer2 = RawSocketSniffer("127.0.0.1", on_packet=lambda _p: None)
    ok2, msg2 = sniffer2.start()
    assert ok2 is False
    assert "Administrator" in msg2
    assert sniffer2.is_running is False
    mock_sock_os.close.assert_called_once()
    sniffer2.stop()


def test_raw_sniffer_mocked_capture_loop_and_clean_stop(monkeypatch) -> None:
    received: list[PacketRecord] = []
    sample_raw = build_tcp_packet(src_port=55555, dst_port=443, flags=0x02)

    call_count = 0

    def fake_recvfrom(_bufsize: int):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return sample_raw, ("192.168.1.10", 0)
        raise socket.timeout()

    mock_sock = MagicMock()
    mock_sock.recvfrom.side_effect = fake_recvfrom
    monkeypatch.setattr("src.core.raw_sniffer.socket.socket", lambda *a, **kw: mock_sock)

    sniffer = RawSocketSniffer("192.168.1.10", on_packet=received.append)
    ok, _msg = sniffer.start()
    assert ok is True
    assert sniffer.is_running is True

    # Wait briefly for the first packet to be decoded
    deadline = time.monotonic() + 1.5
    while not received and time.monotonic() < deadline:
        time.sleep(0.02)

    sniffer.stop()
    assert sniffer.is_running is False
    assert len(received) == 1
    assert received[0].src_port == 55555
    assert received[0].tcp_flags == "SYN"


# ---------------------------------------------------------------------------
# 1.2 Port Monitor, Privilege Utils & Anomaly Detector Edge Cases
# ---------------------------------------------------------------------------


def test_ip_classification_comprehensive_edge_cases() -> None:
    private_cases = [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.50",
        "169.254.1.1",
        "::1",
        "",
        "not-an-ip",
        "0.0.0.0",
        "*",
    ]
    for ip in private_cases:
        assert is_private_or_loopback_ip(ip) is True, f"Expected private/safe for {ip!r}"

    public_cases = ["8.8.8.8", "1.1.1.1"]
    for ip in public_cases:
        assert is_private_or_loopback_ip(ip) is False, f"Expected public for {ip!r}"


def test_port_monitor_protected_and_gone_processes(monkeypatch) -> None:
    fake_conns = [
        SimpleNamespace(
            pid=111,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="127.0.0.1", port=8000),
            raddr=SimpleNamespace(ip="8.8.8.8", port=443),
            status="ESTABLISHED",
        ),
        SimpleNamespace(
            pid=222,
            type=socket.SOCK_DGRAM,
            laddr=SimpleNamespace(ip="0.0.0.0", port=5353),
            raddr=(),
            status="NONE",
        ),
        SimpleNamespace(
            pid=None,
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="127.0.0.1", port=445),
            raddr=(),
            status="LISTEN",
        ),
    ]

    def fake_process(pid: int):
        if pid == 111:
            raise psutil.AccessDenied(pid)
        if pid == 222:
            raise psutil.NoSuchProcess(pid)
        raise AssertionError(f"Unexpected pid {pid}")

    monkeypatch.setattr("src.core.port_monitor.psutil.net_connections", lambda kind="inet": fake_conns)
    monkeypatch.setattr("src.core.port_monitor.psutil.Process", fake_process)

    monitor = PortAndBandwidthMonitor()
    snapshot = monitor.snapshot_connections()
    assert len(snapshot) == 3

    by_pid = {c.pid: c for c in snapshot}
    assert by_pid[111].process_name == "System / Protected"
    assert by_pid[111].is_external is True
    assert by_pid[222].process_name == "System / Protected"
    assert by_pid[222].protocol == ProtocolType.UDP
    assert by_pid[0].process_name == "System / Idle"


def test_bandwidth_counter_reset_and_zero_elapsed_protection(monkeypatch) -> None:
    # Simulate identical bytes, counter rollback (reset), and zero elapsed time
    io_samples = iter(
        [
            SimpleNamespace(bytes_recv=50_000, bytes_sent=25_000),
            SimpleNamespace(bytes_recv=50_000, bytes_sent=25_000),  # zero delta, zero elapsed
            SimpleNamespace(bytes_recv=10_000, bytes_sent=5_000),   # counter reset (smaller values)
        ]
    )
    mono_times = iter([200.0, 200.0, 200.0])

    monkeypatch.setattr("src.core.port_monitor.psutil.net_io_counters", lambda: next(io_samples))
    monkeypatch.setattr("src.core.port_monitor.time.monotonic", lambda: next(mono_times))

    monitor = PortAndBandwidthMonitor()
    s1 = monitor.sample_bandwidth()
    s2 = monitor.sample_bandwidth()
    s3 = monitor.sample_bandwidth()

    for sample in (s1, s2, s3):
        assert sample.recv_kbps >= 0.0
        assert sample.sent_kbps >= 0.0
    assert s2.recv_kbps == 0.0 and s2.sent_kbps == 0.0
    assert s3.recv_kbps == 0.0 and s3.sent_kbps == 0.0


def test_anomaly_boundaries_and_deduplication(socket_factory) -> None:
    detector = NetworkAnomalyDetector(
        close_wait_threshold=5,
        socket_growth_threshold=10,
        watched_ports={4444, 3389},
    )

    # CLOSE_WAIT boundary: threshold - 1 => 0 alerts
    cw_4 = [
        socket_factory(pid=1001, process_name="svc.exe", local_port=5000 + i, status="CLOSE_WAIT")
        for i in range(4)
    ]
    assert detector.evaluate(cw_4) == []

    # CLOSE_WAIT boundary: threshold => CRITICAL
    cw_5 = cw_4 + [
        socket_factory(pid=1001, process_name="svc.exe", local_port=5004, status="CLOSE_WAIT")
    ]
    alerts = detector.evaluate(cw_5)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "CLOSE_WAIT_LEAK"
    assert alerts[0].severity == AlertSeverity.CRITICAL

    # SOCKET_GROWTH_SPIKE: baseline of 3 sockets -> jump to 3 + 10
    base_3 = [
        socket_factory(pid=2002, process_name="pool.exe", local_port=6000 + i, status="ESTABLISHED")
        for i in range(3)
    ]
    assert detector.evaluate(base_3) == []

    spiked_13 = base_3 + [
        socket_factory(pid=2002, process_name="pool.exe", local_port=6010 + i, status="ESTABLISHED")
        for i in range(10)
    ]
    growth_alerts = detector.evaluate(spiked_13)
    assert len(growth_alerts) == 1
    assert growth_alerts[0].rule_name == "SOCKET_GROWTH_SPIKE"
    assert growth_alerts[0].severity == AlertSeverity.WARNING
    # Identical next tick must deduplicate
    assert detector.evaluate(spiked_13) == []

    # WATCHED_PORT on both local (3389) and remote (4444)
    watched_conns = [
        socket_factory(
            pid=3003,
            process_name="rdp.exe",
            local_ip="0.0.0.0",
            local_port=3389,
            remote_ip="",
            remote_port=None,
            status="LISTEN",
            is_external=False,
        ),
        socket_factory(
            pid=3004,
            process_name="shell.exe",
            local_ip="192.168.1.5",
            local_port=58000,
            remote_ip="8.8.8.8",
            remote_port=4444,
            status="ESTABLISHED",
            is_external=True,
        ),
    ]
    w_alerts = detector.evaluate(watched_conns)
    watched_only = [a for a in w_alerts if a.rule_name == "WATCHED_PORT"]
    assert len(watched_only) == 2
    assert all(a.severity == AlertSeverity.CRITICAL for a in watched_only)

    # EXTERNAL_TELEMETRY: standard ports (80, 443, 53) must NOT trigger; non-standard port MUST trigger once
    std_external = [
        socket_factory(
            pid=4001,
            process_name="browser.exe",
            local_ip="192.168.1.5",
            local_port=59000 + idx,
            remote_ip="1.1.1.1",
            remote_port=port,
            status="ESTABLISHED",
            is_external=True,
        )
        for idx, port in enumerate((80, 443, 53))
    ]
    assert detector.evaluate(std_external) == []

    non_std_external = [
        socket_factory(
            pid=4002,
            process_name="custom_sync.exe",
            local_ip="192.168.1.5",
            local_port=59100,
            remote_ip="1.1.1.1",
            remote_port=9443,
            status="ESTABLISHED",
            is_external=True,
        )
    ]
    ext_alerts = detector.evaluate(non_std_external)
    assert len(ext_alerts) == 1
    assert ext_alerts[0].rule_name == "EXTERNAL_TELEMETRY"
    assert detector.evaluate(non_std_external) == []
