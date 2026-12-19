"""psutil-backed socket and process helpers with safe access-denied handling."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import psutil

Connection = Any


def _process_connections(proc: psutil.Process) -> list[Connection]:
    """Return inet connections for a process across psutil API versions."""
    getter = getattr(proc, "net_connections", None)
    if getter is None:
        getter = proc.connections
    connections: list[Connection] = getter(kind="inet")
    return connections


def safe_iter_processes() -> list[psutil.Process]:
    """Iterate processes, silently skipping those that cannot be inspected.

    The connections snapshot is stored under ``proc.info["connections"]``.
    Access-denied errors are expected for other users' processes on Windows and
    Linux and are never propagated.
    """
    processes: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name", "username"]):
        try:
            proc.info["connections"] = _process_connections(proc)
            processes.append(proc)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except Exception:  # noqa: BLE001 - a single bad process must not stop the scan
            continue
    return processes


def safe_net_connections(pid: int | None = None) -> list[Connection]:
    """Return network connections, handling access denied gracefully."""
    try:
        if pid is not None:
            proc = psutil.Process(pid)
            return list(_process_connections(proc))
        return list(psutil.net_connections(kind="inet"))
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
        # Return an empty list instead of crashing; the caller can retry as admin.
        return []
    except Exception:  # noqa: BLE001 - platform backends may raise OSError
        return []


def map_connections_to_processes() -> dict[int, list[Connection]]:
    """Map each inspectable PID to its open inet connections."""
    mapping: dict[int, list[Connection]] = {}
    for proc in safe_iter_processes():
        try:
            conns = safe_net_connections(proc.pid)
            if conns:
                mapping[proc.pid] = conns
        except Exception:  # noqa: BLE001
            continue
    return mapping


def get_local_ips() -> set[str]:
    """Determine local IPv4 addresses visible to the host, excluding loopback."""
    ips: set[str] = set()
    try:
        interfaces = psutil.net_if_addrs()
    except Exception:  # noqa: BLE001
        return ips

    for addrs in interfaces.values():
        for addr in addrs:
            if addr.family == psutil.AF_LINK:
                continue  # skip MAC addresses
            if addr.family != socket.AF_INET and "." not in str(addr.address):
                continue  # skip IPv6
            try:
                ip = ipaddress.IPv4Address(addr.address)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_unspecified:
                continue
            ips.add(str(ip))
    return ips
