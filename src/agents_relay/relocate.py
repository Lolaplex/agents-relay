"""Find a paired computer again after its address in the local network changed.

Only for hubs that were paired by a private IPv4 address. Every candidate has
to sign our nonce together with the address it was reached at, with the key
seen at pairing. So nothing secret goes to a stranger, and a computer in
between cannot pass the question on: the real one would sign its own address.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import secrets
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .discovery import _probe

log = logging.getLogger("agents_relay.relocate")

LOCATE_DOMAIN = "agents-relay/hub-address/1"
_LAN = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _message(nonce: str, address: str) -> bytes:
    return f"{LOCATE_DOMAIN}\n{nonce}\n{address}".encode("utf-8")


def prove_address(nonce: str, connection) -> dict:
    """What the hub answers: its key and a signature over the reached address."""
    from .devicekeys import device_did, sign_device

    host, port = connection.getsockname()[:2]
    address = f"{str(host).removeprefix('::ffff:')}:{port}"
    return {"hub_did": device_did(), "address": address, "proof": sign_device(_message(nonce, address))}


def _is_lan(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in net for net in _LAN)


def _is_the_hub(ip: str, port: int, hub_did: str, device_id: str) -> bool:
    from .devicekeys import verify_did_signature

    nonce, address = secrets.token_urlsafe(24), f"{ip}:{port}"
    req = urllib.request.Request(
        f"http://{address}/v1/hub/keyauth",
        data=json.dumps({"device_id": device_id, "locate": nonce}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "agents-relay/device"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read(65536))
    except (OSError, ValueError):
        return False
    return (isinstance(body, dict) and body.get("hub_did") == hub_did
            and verify_did_signature(hub_did, _message(nonce, address), str(body.get("proof") or "")))


def find_moved_hub(hub_url: str, hub_did: str, device_id: str, *, own_ip: str = "",
                   probe=_probe) -> str:
    """The hub's new origin in the own /24 network, or empty."""
    parts = urllib.parse.urlsplit(hub_url)
    port = parts.port or 80
    if parts.scheme != "http" or not hub_did or not _is_lan(parts.hostname or ""):
        return ""
    if not own_ip:
        from .http_adapter import _default_route_ipv4

        own_ip = _default_route_ipv4()
    if not _is_lan(own_ip):
        return ""
    hosts = [str(ip) for ip in ipaddress.ip_network(f"{own_ip}/24", strict=False).hosts()
             if str(ip) not in (own_ip, parts.hostname)]
    with ThreadPoolExecutor(max_workers=64) as pool:
        alive = [ip for ip, up in zip(hosts, pool.map(lambda ip: probe(ip, port), hosts)) if up]
    for ip in alive:
        if _is_the_hub(ip, port, hub_did, device_id):
            log.info("a paired computer was found at a new address")
            return f"http://{ip}:{port}"
    return ""
