"""Windows privilege detection, local IPv4 interface enumeration, and IP classification."""

from __future__ import annotations

import ctypes
import ipaddress
import platform
import socket

import psutil


def is_windows_admin() -> bool:
    """Return True if the current process is running with Windows Administrator privileges."""
    if platform.system().lower() != "windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_local_ipv4_interfaces() -> list[tuple[str, str]]:
    """Enumerate active local IPv4 interfaces as (interface_name, ip_address) pairs.

    Non-loopback active interfaces are ordered first; always ensures at least
    a loopback fallback entry ("Loopback", "127.0.0.1") is present.
    """
    primary: list[tuple[str, str]] = []
    loopbacks: list[tuple[str, str]] = []
    seen_ips: set[str] = set()

    try:
        if_addrs = psutil.net_if_addrs()
        if_stats = psutil.net_if_stats()
    except Exception:
        return [("Loopback", "127.0.0.1")]

    for iface_name, addr_list in if_addrs.items():
        stats = if_stats.get(iface_name)
        is_up = True if stats is None else bool(stats.isup)
        if not is_up:
            continue

        for addr in addr_list:
            if addr.family != socket.AF_INET:
                continue
            ip_str = (addr.address or "").strip()
            if not ip_str or ip_str in seen_ips:
                continue
            seen_ips.add(ip_str)
            if ip_str.startswith("127."):
                loopbacks.append((iface_name, ip_str))
            else:
                primary.append((iface_name, ip_str))

    result = primary + loopbacks
    if not any(ip == "127.0.0.1" for _, ip in result):
        result.append(("Loopback", "127.0.0.1"))
    return result


def is_private_or_loopback_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is loopback, RFC1918 private, link-local, multicast, or unspecified.

    Empty or malformed strings return True so they are not falsely flagged as external IPs.
    """
    cleaned = (ip_str or "").strip()
    if not cleaned or cleaned in {"*", "0.0.0.0", "::"}:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )
