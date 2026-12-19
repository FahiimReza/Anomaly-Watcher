from __future__ import annotations

import ipaddress
from typing import Any

import pytest

import anomaly_watcher.sockets as sockets


def test_get_local_ips_returns_valid_non_loopback_ipv4() -> None:
    ips = sockets.get_local_ips()
    assert isinstance(ips, set)
    for raw in ips:
        address = ipaddress.IPv4Address(raw)
        assert not address.is_loopback
        assert "." in raw


def test_safe_net_connections_handles_unknown_pid() -> None:
    assert sockets.safe_net_connections(pid=99_999_999) == []


def test_safe_iter_processes_and_mapping() -> None:
    processes = sockets.safe_iter_processes()
    assert isinstance(processes, list)

    mapping = sockets.map_connections_to_processes()
    assert isinstance(mapping, dict)
    for pid, connections in mapping.items():
        assert isinstance(pid, int)
        assert isinstance(connections, list)
        assert connections


def test_map_connections_uses_safe_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProcess:
        pid = 4242

    calls: list[int] = []

    def fake_connections(pid: int | None = None) -> list[Any]:
        calls.append(pid if pid is not None else -1)
        if pid == 4242:
            return [object()]
        if pid == 4343:
            raise PermissionError("denied")
        return []

    monkeypatch.setattr(sockets, "safe_iter_processes", lambda: [FakeProcess()])
    monkeypatch.setattr(sockets, "safe_net_connections", fake_connections)

    mapping = sockets.map_connections_to_processes()
    assert calls == [4242]
    assert list(mapping) == [4242]
    assert len(mapping[4242]) == 1


def test_safe_accessors_swallow_psutil_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    import psutil

    def raise_access_denied(*_args: object, **_kwargs: object) -> object:
        raise psutil.AccessDenied(pid=1)

    monkeypatch.setattr(sockets, "_process_connections", raise_access_denied)
    assert sockets.safe_net_connections(pid=1) == []
