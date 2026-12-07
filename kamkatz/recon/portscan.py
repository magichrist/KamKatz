"""Async TCP connect scan with per-service banner grabbing."""

from __future__ import annotations

import asyncio

from ..core.models import Device, Service
from ..core.net import TLS_PORTS, NetConfig, grab_banner, port_name, tcp_connect

#: probes that make a service identify itself
_BANNER_PROBES: dict[str, bytes] = {
    "rtsp": b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: KAMKATZ\r\n\r\n",
    "telnet": b"",
    "ssh": b"",
    "ftp": b"",
}


def _raise_if_cancelled(cancel_token: object) -> None:
    """Duck-typed cancellation check: any token with ``raise_if_cancelled`` works."""
    check = getattr(cancel_token, "raise_if_cancelled", None)
    if callable(check):
        check()


def _is_cancelled(cancel_token: object) -> bool:
    return bool(getattr(cancel_token, "cancelled", False))


async def scan_host(
    host: str,
    ports: list[int],
    cfg: NetConfig,
    *,
    banners: bool = True,
    cancel_token: object = None,
) -> Device:
    """Connect-scan one host and return a Device with whatever answered.

    With a ``cancel_token`` no new port probe starts once it is cancelled; the
    services already found are kept on the returned device (partial results).
    """
    device = Device(host=host)
    sem = asyncio.Semaphore(cfg.host_concurrency)

    async def probe(port: int) -> Service | None:
        async with sem:
            _raise_if_cancelled(cancel_token)
            if not await tcp_connect(host, port, cfg.connect_timeout):
                return None
            name = port_name(port)
            svc = Service(port=port, name=name, tls=port in TLS_PORTS)
            if name == "unknown":
                # an unrecognised port is still probably a web interface on this gear;
                # fingerprinting resets this to "unknown" if nothing speaks HTTP
                svc.name = "http"
                svc.extra["assumed_http"] = True
            if banners and name in _BANNER_PROBES:
                _raise_if_cancelled(cancel_token)
                svc.banner = (
                    await grab_banner(host, port, cfg.timeout, _BANNER_PROBES[name])
                ).strip()
            return svc

    results = await asyncio.gather(*(probe(p) for p in ports), return_exceptions=True)
    cancelled = False
    for r in results:
        if isinstance(r, Service):
            device.services.append(r)
        elif isinstance(r, asyncio.CancelledError):
            cancelled = True
        elif isinstance(r, BaseException):
            device.errors.append(f"portscan: {type(r).__name__}: {r}")
    device.services.sort(key=lambda s: s.port)
    if cancelled:
        if _is_cancelled(cancel_token):
            device.errors.append("portscan cancelled")
            return device
        raise asyncio.CancelledError("portscan cancelled")
    return device


async def scan_hosts(
    hosts: list[str],
    ports: list[int],
    cfg: NetConfig,
    *,
    banners: bool = True,
    on_host: object = None,
    cancel_token: object = None,
) -> list[Device]:
    """Scan many hosts, at most cfg.concurrency host-scans in flight.

    ``on_host`` is an optional callable taking the finished Device, used for progress.
    On token cancellation the already-scanned devices are returned (one Device
    per host, unfinished hosts carry a ``portscan cancelled`` error) instead of
    raising, so the caller keeps partial results.
    """
    sem = asyncio.Semaphore(max(1, cfg.concurrency // max(1, len(ports) // 8 or 1)))

    async def one(host: str) -> Device:
        async with sem:
            _raise_if_cancelled(cancel_token)
            device = await scan_host(
                host, ports, cfg, banners=banners, cancel_token=cancel_token
            )
            if callable(on_host):
                on_host(device)
            return device

    out = await asyncio.gather(*(one(h) for h in hosts), return_exceptions=True)
    devices: list[Device] = []
    for host, r in zip(hosts, out, strict=False):
        if isinstance(r, Device):
            devices.append(r)
        elif isinstance(r, asyncio.CancelledError):
            if not _is_cancelled(cancel_token):
                raise asyncio.CancelledError("portscan cancelled")
            d = Device(host=host)
            d.errors.append("portscan cancelled")
            devices.append(d)
        else:
            d = Device(host=host)
            d.errors.append(f"portscan failed: {r}")
            devices.append(d)
    return devices
