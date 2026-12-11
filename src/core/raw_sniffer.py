"""Pure-Python IPv4/TCP/UDP/ICMP binary packet decoder and Windows SIO_RCVALL sniffer."""

from __future__ import annotations

import socket
import struct
import threading
from datetime import datetime
from typing import Callable, Optional

from src.models.network_models import PacketRecord, ProtocolType
from src.utils.logger import get_logger

# Standard IPv4 protocol numbers
IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

# TCP flag bitmasks (in canonical display order)
_TCP_FLAG_BITS: tuple[tuple[int, str], ...] = (
    (0x02, "SYN"),
    (0x10, "ACK"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x20, "URG"),
)

_ICMP_TYPE_LABELS: dict[int, str] = {
    0: "Echo Reply",
    3: "Dest Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}


def decode_tcp_flags(flags_byte: int) -> str:
    """Decode a TCP flags byte into a comma-separated string (e.g., 'SYN,ACK')."""
    active = [name for mask, name in _TCP_FLAG_BITS if flags_byte & mask]
    return ",".join(active)


def parse_ipv4_packet(raw_bytes: bytes, packet_id: int) -> Optional[PacketRecord]:
    """Decode raw IPv4 frame bytes into a PacketRecord.

    Supports TCP, UDP, ICMP, and OTHER IPv4 protocols. Returns None cleanly on
    truncated, non-IPv4, or malformed inputs without raising struct.error.
    """
    if not raw_bytes or len(raw_bytes) < 20:
        return None

    try:
        (
            version_ihl,
            _tos,
            total_length,
            _identification,
            _flags_offset,
            ttl,
            proto,
            _checksum,
            src_raw,
            dst_raw,
        ) = struct.unpack("!BBHHHBBH4s4s", raw_bytes[:20])
    except struct.error:
        return None

    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_bytes) < ihl:
        return None

    src_ip = socket.inet_ntoa(src_raw)
    dst_ip = socket.inet_ntoa(dst_raw)
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    length_bytes = max(len(raw_bytes), total_length)

    payload = raw_bytes[ihl:]

    if proto == IPPROTO_TCP:
        if len(payload) < 20:
            return None
        try:
            src_port, dst_port, _seq, _ack, offset_reserved, flags_byte = struct.unpack(
                "!HHLLBB", payload[:14]
            )
        except struct.error:
            return None
        tcp_header_len = (offset_reserved >> 4) * 4
        if tcp_header_len < 20:
            tcp_header_len = 20
        tcp_flags = decode_tcp_flags(flags_byte)
        tcp_payload_len = max(0, len(payload) - tcp_header_len)
        flag_display = f"[{tcp_flags}]" if tcp_flags else "[NONE]"
        info = f"{src_port} -> {dst_port} {flag_display} Len={tcp_payload_len}"
        return PacketRecord(
            packet_id=packet_id,
            timestamp=timestamp,
            protocol=ProtocolType.TCP,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length_bytes=length_bytes,
            ttl=ttl,
            tcp_flags=tcp_flags,
            info=info,
        )

    if proto == IPPROTO_UDP:
        if len(payload) < 8:
            return None
        try:
            src_port, dst_port, udp_len, _udp_checksum = struct.unpack("!HHHH", payload[:8])
        except struct.error:
            return None
        udp_payload_len = max(0, udp_len - 8)
        info = f"{src_port} -> {dst_port} UDP Len={udp_payload_len}"
        return PacketRecord(
            packet_id=packet_id,
            timestamp=timestamp,
            protocol=ProtocolType.UDP,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length_bytes=length_bytes,
            ttl=ttl,
            tcp_flags="",
            info=info,
        )

    if proto == IPPROTO_ICMP:
        if len(payload) < 4:
            return None
        try:
            icmp_type, icmp_code, _icmp_checksum = struct.unpack("!BBH", payload[:4])
        except struct.error:
            return None
        label = _ICMP_TYPE_LABELS.get(icmp_type, f"Type {icmp_type}")
        info = f"ICMP {label} (type={icmp_type}, code={icmp_code})"
        return PacketRecord(
            packet_id=packet_id,
            timestamp=timestamp,
            protocol=ProtocolType.ICMP,
            src_ip=src_ip,
            src_port=None,
            dst_ip=dst_ip,
            dst_port=None,
            length_bytes=length_bytes,
            ttl=ttl,
            tcp_flags="",
            info=info,
        )

    return PacketRecord(
        packet_id=packet_id,
        timestamp=timestamp,
        protocol=ProtocolType.OTHER,
        src_ip=src_ip,
        src_port=None,
        dst_ip=dst_ip,
        dst_port=None,
        length_bytes=length_bytes,
        ttl=ttl,
        tcp_flags="",
        info=f"IPv4 Proto {proto} ({len(payload)} bytes)",
    )


class RawSocketSniffer:
    """Windows SIO_RCVALL raw IPv4 socket sniffer with graceful non-admin fallback."""

    def __init__(
        self,
        bind_ip: str,
        on_packet: Callable[[PacketRecord], None],
        start_packet_id: int = 1,
    ) -> None:
        self._bind_ip = bind_ip
        self._on_packet = on_packet
        self._packet_counter = start_packet_id
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._promiscuous_enabled = False
        self._logger = get_logger()

    @property
    def is_running(self) -> bool:
        """Return True while the capture thread is active."""
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def start(self) -> tuple[bool, str]:
        """Bind the raw IPv4 socket, enable SIO_RCVALL on Windows, and launch the capture loop."""
        if self.is_running:
            return True, f"Raw packet capture already active on {self._bind_ip}."

        self._stop_event.clear()
        self._promiscuous_enabled = False
        sock: Optional[socket.socket] = None

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((self._bind_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.settimeout(0.5)

            if hasattr(socket, "SIO_RCVALL") and hasattr(socket, "RCVALL_ON"):
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                self._promiscuous_enabled = True

            self._sock = sock
            self._thread = threading.Thread(
                target=self._capture_loop,
                name=f"RawSocketSniffer-{self._bind_ip}",
                daemon=True,
            )
            self._thread.start()
            msg = f"Raw IPv4 capture active on {self._bind_ip} (SIO_RCVALL enabled)."
            self._logger.info(msg)
            return True, msg
        except (PermissionError, OSError) as exc:
            self._logger.warning("Raw socket capture unavailable on %s: %s", self._bind_ip, exc)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self._sock = None
            return (
                False,
                "Raw packet capture requires Administrator privileges; running in Process & Bandwidth Monitor mode.",
            )

    def _capture_loop(self) -> None:
        """Continuously receive raw IPv4 datagrams until stop() is signaled."""
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                raw_data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            record = parse_ipv4_packet(raw_data, self._packet_counter)
            if record is not None:
                self._packet_counter += 1
                try:
                    self._on_packet(record)
                except Exception as exc:
                    self._logger.debug("Packet callback error: %s", exc)

    def stop(self) -> None:
        """Disable SIO_RCVALL cleanly, close the socket, and join the capture thread."""
        self._stop_event.set()
        sock = self._sock
        if sock is not None:
            if self._promiscuous_enabled and hasattr(socket, "SIO_RCVALL") and hasattr(socket, "RCVALL_OFF"):
                try:
                    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except OSError:
                    pass
                self._promiscuous_enabled = False
            try:
                sock.close()
            except OSError:
                pass
            self._sock = None

        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.5)
        self._thread = None
