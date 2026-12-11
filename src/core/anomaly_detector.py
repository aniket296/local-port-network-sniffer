"""Socket leak, watched-port, and unauthorized external telemetry anomaly detector."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Iterable, Optional

from src.models.network_models import AlertSeverity, AnomalyAlert, SocketConnection

STANDARD_EXTERNAL_PORTS: frozenset[int] = frozenset({53, 80, 443})
DEFAULT_WATCHED_PORTS: frozenset[int] = frozenset({23, 445, 3389, 4444, 6667, 8081})
BACKGROUND_TELEMETRY_HINTS: tuple[str, ...] = (
    "telemetry",
    "updater",
    "agent",
    "daemon",
    "svc",
    "collector",
    "beacon",
)


class NetworkAnomalyDetector:
    """Evaluates active socket snapshots for leaks, spikes, watched ports, and telemetry."""

    def __init__(
        self,
        close_wait_threshold: int = 5,
        socket_growth_threshold: int = 15,
        watched_ports: Optional[Iterable[int]] = None,
    ) -> None:
        self.close_wait_threshold = max(1, int(close_wait_threshold))
        self.socket_growth_threshold = max(1, int(socket_growth_threshold))
        self.watched_ports: set[int] = (
            set(watched_ports) if watched_ports is not None else set(DEFAULT_WATCHED_PORTS)
        )
        self._pid_baseline_counts: dict[int, int] = {}
        self._seen_alert_keys: set[tuple[str, Optional[int], str]] = set()
        self._alert_seq: int = 0

    def reset(self) -> None:
        """Clear PID baselines and alert deduplication memory."""
        self._pid_baseline_counts.clear()
        self._seen_alert_keys.clear()
        self._alert_seq = 0

    def _next_alert_id(self) -> str:
        self._alert_seq += 1
        return f"ALRT-{self._alert_seq:04d}"

    def _emit_once(
        self,
        dedup_key: tuple[str, Optional[int], str],
        severity: AlertSeverity,
        rule_name: str,
        pid: Optional[int],
        process_name: str,
        summary: str,
        details: str,
        timestamp: str,
        out_alerts: list[AnomalyAlert],
    ) -> None:
        if dedup_key in self._seen_alert_keys:
            return
        self._seen_alert_keys.add(dedup_key)
        out_alerts.append(
            AnomalyAlert(
                alert_id=self._next_alert_id(),
                timestamp=timestamp,
                severity=severity,
                rule_name=rule_name,
                pid=pid,
                process_name=process_name,
                summary=summary,
                details=details,
            )
        )

    def evaluate(self, connections: list[SocketConnection]) -> list[AnomalyAlert]:
        """Analyze a snapshot of SocketConnection records and return newly triggered alerts."""
        alerts: list[AnomalyAlert] = []
        timestamp = datetime.now().strftime("%H:%M:%S")

        total_by_pid: dict[int, int] = defaultdict(int)
        close_wait_by_pid: dict[int, int] = defaultdict(int)
        proc_name_by_pid: dict[int, str] = {}

        for conn in connections:
            total_by_pid[conn.pid] += 1
            proc_name_by_pid[conn.pid] = conn.process_name
            if conn.status == "CLOSE_WAIT":
                close_wait_by_pid[conn.pid] += 1

            remote_endpoint = (
                f"{conn.remote_ip}:{conn.remote_port}"
                if conn.remote_ip and conn.remote_port is not None
                else (conn.remote_ip or f"local:{conn.local_port}")
            )

            # Rule 3: WATCHED_PORT (CRITICAL)
            matched_watched: Optional[int] = None
            if conn.remote_port is not None and conn.remote_port in self.watched_ports:
                matched_watched = conn.remote_port
            elif conn.local_port in self.watched_ports:
                matched_watched = conn.local_port

            if matched_watched is not None:
                self._emit_once(
                    dedup_key=("WATCHED_PORT", conn.pid, f"{remote_endpoint}:{matched_watched}"),
                    severity=AlertSeverity.CRITICAL,
                    rule_name="WATCHED_PORT",
                    pid=conn.pid,
                    process_name=conn.process_name,
                    summary=f"Watched port {matched_watched} active on {conn.process_name}",
                    details=(
                        f"PID {conn.pid} ({conn.process_name}) {conn.protocol.value} "
                        f"{conn.local_ip}:{conn.local_port} -> {remote_endpoint} [{conn.status}]"
                    ),
                    timestamp=timestamp,
                    out_alerts=alerts,
                )

            # Rule 4: EXTERNAL_TELEMETRY (WARNING for non-standard ports, INFO for background procs)
            if conn.is_external and conn.status == "ESTABLISHED":
                is_non_standard_port = (
                    conn.remote_port is not None and conn.remote_port not in STANDARD_EXTERNAL_PORTS
                )
                lower_proc = conn.process_name.lower()
                is_bg_proc = any(hint in lower_proc for hint in BACKGROUND_TELEMETRY_HINTS)

                if is_non_standard_port or is_bg_proc:
                    severity = AlertSeverity.WARNING if is_non_standard_port else AlertSeverity.INFO
                    reason = (
                        f"non-standard external port {conn.remote_port}"
                        if is_non_standard_port
                        else "background process external connection"
                    )
                    self._emit_once(
                        dedup_key=("EXTERNAL_TELEMETRY", conn.pid, remote_endpoint),
                        severity=severity,
                        rule_name="EXTERNAL_TELEMETRY",
                        pid=conn.pid,
                        process_name=conn.process_name,
                        summary=f"Outbound external telemetry ({reason}): {conn.process_name}",
                        details=(
                            f"PID {conn.pid} established {conn.protocol.value} connection to "
                            f"public endpoint {remote_endpoint} from {conn.local_ip}:{conn.local_port}"
                        ),
                        timestamp=timestamp,
                        out_alerts=alerts,
                    )

        # Rule 1 & Rule 2: Per-PID CLOSE_WAIT_LEAK and SOCKET_GROWTH_SPIKE
        for pid, total_count in total_by_pid.items():
            proc_name = proc_name_by_pid.get(pid, "Unknown")

            # Rule 1: CLOSE_WAIT_LEAK (CRITICAL)
            cw_count = close_wait_by_pid.get(pid, 0)
            if cw_count >= self.close_wait_threshold:
                self._emit_once(
                    dedup_key=("CLOSE_WAIT_LEAK", pid, "CLOSE_WAIT"),
                    severity=AlertSeverity.CRITICAL,
                    rule_name="CLOSE_WAIT_LEAK",
                    pid=pid,
                    process_name=proc_name,
                    summary=f"CLOSE_WAIT socket leak: {proc_name} holds {cw_count} lingering sockets",
                    details=(
                        f"PID {pid} ({proc_name}) has {cw_count} sockets stuck in CLOSE_WAIT "
                        f"(threshold >= {self.close_wait_threshold}). Indicates unclosed sockets."
                    ),
                    timestamp=timestamp,
                    out_alerts=alerts,
                )

            # Rule 2: SOCKET_GROWTH_SPIKE (WARNING)
            if pid not in self._pid_baseline_counts:
                self._pid_baseline_counts[pid] = total_count
            else:
                baseline = self._pid_baseline_counts[pid]
                growth = total_count - baseline
                if growth >= self.socket_growth_threshold:
                    self._emit_once(
                        dedup_key=("SOCKET_GROWTH_SPIKE", pid, "GROWTH"),
                        severity=AlertSeverity.WARNING,
                        rule_name="SOCKET_GROWTH_SPIKE",
                        pid=pid,
                        process_name=proc_name,
                        summary=f"Socket growth spike: {proc_name} +{growth} sockets above baseline",
                        details=(
                            f"PID {pid} ({proc_name}) grew from baseline {baseline} to {total_count} "
                            f"open sockets (+{growth}, threshold >= {self.socket_growth_threshold})."
                        ),
                        timestamp=timestamp,
                        out_alerts=alerts,
                    )

        return alerts
