"""Unit tests for IP classification, bandwidth sampling, and anomaly detection rules."""

from __future__ import annotations

from types import SimpleNamespace

from src.core.anomaly_detector import NetworkAnomalyDetector
from src.core.port_monitor import PortAndBandwidthMonitor
from src.models.network_models import AlertSeverity
from src.utils.privileges import is_private_or_loopback_ip


def test_ip_classification_private_loopback_and_public() -> None:
    assert is_private_or_loopback_ip("127.0.0.1") is True
    assert is_private_or_loopback_ip("::1") is True
    assert is_private_or_loopback_ip("10.12.0.1") is True
    assert is_private_or_loopback_ip("172.16.5.2") is True
    assert is_private_or_loopback_ip("192.168.0.100") is True
    assert is_private_or_loopback_ip("169.254.10.20") is True
    assert is_private_or_loopback_ip("224.0.0.251") is True
    assert is_private_or_loopback_ip("") is True

    assert is_private_or_loopback_ip("8.8.8.8") is False
    assert is_private_or_loopback_ip("1.1.1.1") is False
    assert is_private_or_loopback_ip("142.250.190.46") is False


def test_bandwidth_sampler_computes_non_negative_kbps(monkeypatch) -> None:
    ticks = iter(
        [
            SimpleNamespace(bytes_recv=10_000, bytes_sent=5_000),
            SimpleNamespace(bytes_recv=20_240, bytes_sent=10_120),
        ]
    )
    times = iter([100.0, 101.0])

    monkeypatch.setattr("src.core.port_monitor.psutil.net_io_counters", lambda: next(ticks))
    monkeypatch.setattr("src.core.port_monitor.time.monotonic", lambda: next(times))

    monitor = PortAndBandwidthMonitor()
    first = monitor.sample_bandwidth()
    assert first.recv_kbps == 0.0
    assert first.sent_kbps == 0.0

    second = monitor.sample_bandwidth()
    assert second.recv_kbps == 10.0  # 10240 bytes / 1024 / 1.0s
    assert second.sent_kbps == 5.0   # 5120 bytes / 1024 / 1.0s


def test_close_wait_leak_rule_and_deduplication(socket_factory) -> None:
    detector = NetworkAnomalyDetector(close_wait_threshold=4, socket_growth_threshold=20)
    conns = [
        socket_factory(pid=501, process_name="leaky.exe", local_port=5000 + i, status="CLOSE_WAIT")
        for i in range(4)
    ]
    alerts = detector.evaluate(conns)
    cw_alerts = [a for a in alerts if a.rule_name == "CLOSE_WAIT_LEAK"]
    assert len(cw_alerts) == 1
    assert cw_alerts[0].severity == AlertSeverity.CRITICAL
    assert cw_alerts[0].pid == 501

    # Re-evaluating the same snapshot must deduplicate
    assert detector.evaluate(conns) == []


def test_socket_growth_spike_rule(socket_factory) -> None:
    detector = NetworkAnomalyDetector(close_wait_threshold=50, socket_growth_threshold=5)
    baseline = [
        socket_factory(pid=601, process_name="spiky.exe", local_port=6000, status="ESTABLISHED")
    ]
    assert detector.evaluate(baseline) == []

    spiked = baseline + [
        socket_factory(pid=601, process_name="spiky.exe", local_port=6001 + i, status="ESTABLISHED")
        for i in range(5)
    ]
    alerts = detector.evaluate(spiked)
    growth_alerts = [a for a in alerts if a.rule_name == "SOCKET_GROWTH_SPIKE"]
    assert len(growth_alerts) == 1
    assert growth_alerts[0].severity == AlertSeverity.WARNING
    assert growth_alerts[0].pid == 601


def test_watched_port_and_external_telemetry_rules(socket_factory) -> None:
    detector = NetworkAnomalyDetector(
        close_wait_threshold=10,
        socket_growth_threshold=10,
        watched_ports={4444, 3389},
    )
    conns = [
        socket_factory(
            pid=701,
            process_name="telemetry_agent.exe",
            local_ip="192.168.1.5",
            local_port=61000,
            remote_ip="198.51.100.88",
            remote_port=4444,
            status="ESTABLISHED",
            is_external=True,
        ),
        socket_factory(
            pid=702,
            process_name="chrome.exe",
            local_ip="192.168.1.5",
            local_port=61001,
            remote_ip="142.250.190.46",
            remote_port=443,
            status="ESTABLISHED",
            is_external=True,
        ),
    ]
    alerts = detector.evaluate(conns)
    rules = {a.rule_name for a in alerts}
    assert "WATCHED_PORT" in rules
    assert "EXTERNAL_TELEMETRY" in rules

    # Standard HTTPS browser connection should not trigger alerts
    assert all(a.pid != 702 for a in alerts)
