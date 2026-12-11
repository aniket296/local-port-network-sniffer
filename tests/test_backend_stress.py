"""High-throughput 10,000-packet decode, 500-socket anomaly, and 30-tick demo stress benchmark."""

from __future__ import annotations

import time

from src.core.anomaly_detector import NetworkAnomalyDetector
from src.core.demo_traffic import DemoTrafficSimulator
from src.core.raw_sniffer import parse_ipv4_packet
from src.models.network_models import ProtocolType
from tests.conftest import (
    build_icmp_packet,
    build_tcp_packet,
    build_udp_packet,
    make_socket_connection,
)


def test_high_throughput_backend_stress_benchmark() -> None:
    # Pre-construct synthetic binary frames outside the timed decode loop
    tcp_frame = build_tcp_packet(src_port=51000, dst_port=443, flags=0x18, payload=b"x" * 64)
    udp_frame = build_udp_packet(src_port=52000, dst_port=53, payload=b"y" * 32)
    icmp_frame = build_icmp_packet(icmp_type=8, icmp_code=0, payload=b"z" * 16)
    frames = (tcp_frame, udp_frame, icmp_frame)

    # Pre-construct 500 concurrent SocketConnection objects across 25 PIDs
    conns_500 = []
    for idx in range(500):
        pid = 1000 + (idx % 25)
        is_leaker = pid == 1000
        status = "CLOSE_WAIT" if is_leaker else "ESTABLISHED"
        is_ext = (idx % 10 == 0)
        conns_500.append(
            make_socket_connection(
                pid=pid,
                process_name="leaker.exe" if is_leaker else f"worker_{pid}.exe",
                protocol=ProtocolType.TCP,
                local_ip="192.168.1.10",
                local_port=30000 + idx,
                remote_ip="1.1.1.1" if is_ext else "127.0.0.1",
                remote_port=443 if is_ext else 8000,
                status=status,
                is_external=is_ext,
            )
        )

    start_time = time.perf_counter()

    # 1) Decode 10,000 synthetic binary IPv4/TCP/UDP/ICMP packets
    decoded_counts = {ProtocolType.TCP: 0, ProtocolType.UDP: 0, ProtocolType.ICMP: 0}
    for i in range(10_000):
        pkt = parse_ipv4_packet(frames[i % 3], packet_id=i + 1)
        assert pkt is not None
        decoded_counts[pkt.protocol] += 1

    assert sum(decoded_counts.values()) == 10_000
    assert decoded_counts[ProtocolType.TCP] == 3334
    assert decoded_counts[ProtocolType.UDP] == 3333
    assert decoded_counts[ProtocolType.ICMP] == 3333

    # 2) Evaluate 500 concurrent SocketConnections across 50 ticks
    detector = NetworkAnomalyDetector(close_wait_threshold=5, socket_growth_threshold=15)
    total_stress_alerts = 0
    for _tick in range(50):
        alerts = detector.evaluate(conns_500)
        total_stress_alerts += len(alerts)

    # Only PID 1000 has CLOSE_WAIT sockets (20 >= 5), deduplicated to 1 alert across all 50 ticks
    assert total_stress_alerts == 1

    # 3) Run DemoTrafficSimulator for 30 consecutive ticks
    sim = DemoTrafficSimulator(seed=2026)
    demo_detector = NetworkAnomalyDetector(
        close_wait_threshold=5,
        socket_growth_threshold=15,
        watched_ports={4444, 3389, 8081},
    )
    demo_alerts = []
    demo_packets_total = 0
    for _ in range(30):
        d_conns, d_pkts, d_bw = sim.generate_tick()
        assert d_bw.recv_kbps > 0.0 and d_bw.sent_kbps > 0.0
        demo_packets_total += len(d_pkts)
        demo_alerts.extend(demo_detector.evaluate(d_conns))

    elapsed = time.perf_counter() - start_time

    alert_rules = {a.rule_name for a in demo_alerts}
    assert "CLOSE_WAIT_LEAK" in alert_rules
    assert "WATCHED_PORT" in alert_rules
    assert "EXTERNAL_TELEMETRY" in alert_rules
    assert any(a.process_name == "leaky_worker.exe" and a.rule_name == "CLOSE_WAIT_LEAK" for a in demo_alerts)
    assert any(a.process_name == "telemetry_agent.exe" and a.rule_name == "WATCHED_PORT" for a in demo_alerts)
    assert demo_packets_total >= 150
    assert elapsed < 2.0, f"Stress benchmark took {elapsed:.3f}s (expected < 2.0s)"
