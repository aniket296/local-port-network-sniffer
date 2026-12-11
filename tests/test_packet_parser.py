"""Unit tests for binary IPv4/TCP/UDP/ICMP packet decoding."""

from __future__ import annotations

from src.core.raw_sniffer import decode_tcp_flags, parse_ipv4_packet
from src.models.network_models import ProtocolType
from tests.conftest import (
    build_icmp_packet,
    build_ipv4_header,
    build_tcp_packet,
    build_udp_packet,
)


def test_parse_tcp_syn_ack_flags() -> None:
    raw = build_tcp_packet(
        src_ip="10.0.0.5",
        dst_ip="10.0.0.10",
        src_port=52000,
        dst_port=443,
        flags=0x02 | 0x10,  # SYN,ACK
        payload=b"abcdef",
        ttl=128,
    )
    pkt = parse_ipv4_packet(raw, packet_id=1)
    assert pkt is not None
    assert pkt.packet_id == 1
    assert pkt.protocol == ProtocolType.TCP
    assert pkt.src_ip == "10.0.0.5"
    assert pkt.dst_ip == "10.0.0.10"
    assert pkt.src_port == 52000
    assert pkt.dst_port == 443
    assert pkt.ttl == 128
    assert pkt.tcp_flags == "SYN,ACK"
    assert "Len=6" in pkt.info


def test_parse_tcp_fin_ack_and_rst_flags() -> None:
    fin_ack = build_tcp_packet(flags=0x01 | 0x10)
    pkt_fin = parse_ipv4_packet(fin_ack, packet_id=2)
    assert pkt_fin is not None
    assert pkt_fin.tcp_flags == "ACK,FIN"

    rst_pkt = build_tcp_packet(flags=0x04)
    pkt_rst = parse_ipv4_packet(rst_pkt, packet_id=3)
    assert pkt_rst is not None
    assert pkt_rst.tcp_flags == "RST"

    assert decode_tcp_flags(0x08 | 0x10 | 0x20) == "ACK,PSH,URG"


def test_parse_udp_packet() -> None:
    raw = build_udp_packet(
        src_ip="192.168.1.20",
        dst_ip="8.8.8.8",
        src_port=55123,
        dst_port=53,
        payload=b"dns-query-bytes",
        ttl=64,
    )
    pkt = parse_ipv4_packet(raw, packet_id=4)
    assert pkt is not None
    assert pkt.protocol == ProtocolType.UDP
    assert pkt.src_ip == "192.168.1.20"
    assert pkt.dst_ip == "8.8.8.8"
    assert pkt.src_port == 55123
    assert pkt.dst_port == 53
    assert pkt.tcp_flags == ""
    assert "UDP Len=15" in pkt.info


def test_parse_icmp_packet_labels() -> None:
    req = build_icmp_packet(icmp_type=8, icmp_code=0)
    pkt_req = parse_ipv4_packet(req, packet_id=5)
    assert pkt_req is not None
    assert pkt_req.protocol == ProtocolType.ICMP
    assert pkt_req.src_port is None
    assert pkt_req.dst_port is None
    assert "Echo Request" in pkt_req.info

    rep = build_icmp_packet(icmp_type=0, icmp_code=0)
    pkt_rep = parse_ipv4_packet(rep, packet_id=6)
    assert pkt_rep is not None
    assert "Echo Reply" in pkt_rep.info

    unreach = build_icmp_packet(icmp_type=3, icmp_code=1)
    pkt_unreach = parse_ipv4_packet(unreach, packet_id=7)
    assert pkt_unreach is not None
    assert "Dest Unreachable" in pkt_unreach.info


def test_parse_ipv4_with_options_ihl_gt_20() -> None:
    raw = build_tcp_packet(
        src_ip="172.16.0.4",
        dst_ip="172.16.0.9",
        src_port=40000,
        dst_port=8080,
        flags=0x02,
        payload=b"opt",
        ip_options=b"\x01\x01\x01\x01\x01\x01\x01\x01",  # 8 bytes => IHL=28
    )
    pkt = parse_ipv4_packet(raw, packet_id=8)
    assert pkt is not None
    assert pkt.protocol == ProtocolType.TCP
    assert pkt.src_port == 40000
    assert pkt.dst_port == 8080
    assert pkt.tcp_flags == "SYN"


def test_parse_other_protocol() -> None:
    payload = b"\x01\x02\x03\x04"
    raw = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=47, payload_len=len(payload)) + payload
    pkt = parse_ipv4_packet(raw, packet_id=9)
    assert pkt is not None
    assert pkt.protocol == ProtocolType.OTHER
    assert "47" in pkt.info


def test_parse_truncated_and_corrupt_packets_return_none() -> None:
    assert parse_ipv4_packet(b"", packet_id=10) is None
    assert parse_ipv4_packet(b"\x45\x00\x00", packet_id=11) is None

    # Non-IPv4 version nibble (IPv6 = 6)
    bad_ver = b"\x60" + b"\x00" * 39
    assert parse_ipv4_packet(bad_ver, packet_id=12) is None

    # Truncated TCP header (only 10 bytes after IPv4 header)
    trunc_tcp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=6, payload_len=10) + (b"\x00" * 10)
    assert parse_ipv4_packet(trunc_tcp, packet_id=13) is None

    # Truncated UDP header (only 4 bytes)
    trunc_udp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=17, payload_len=4) + (b"\x00" * 4)
    assert parse_ipv4_packet(trunc_udp, packet_id=14) is None

    # Truncated ICMP header (only 2 bytes)
    trunc_icmp = build_ipv4_header("10.0.0.1", "10.0.0.2", proto=1, payload_len=2) + (b"\x00" * 2)
    assert parse_ipv4_packet(trunc_icmp, packet_id=15) is None
