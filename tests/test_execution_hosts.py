"""Execution-fleet host rows: transport aliases without ACL widening."""
from __future__ import annotations

import pytest
from agents_workspace import Host

import agents_relay.http_adapter as ha
from agents_relay import channel, devices
from agents_relay.leases import hub_leases, reset_leases


@pytest.fixture(autouse=True)
def _isolated_execution_host(tmp_path, monkeypatch):
    home = tmp_path / "home"
    host_dir = tmp_path / "host"
    home.mkdir()
    (host_dir / "workspaces" / "default").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGENTS_HOST_DIR", str(host_dir))
    monkeypatch.delenv("AGENTS_WORKSPACE", raising=False)
    channel.reset_hub()
    reset_leases()
    ha.spoke_hosts_fn = None
    try:
        yield
    finally:
        channel.reset_hub()
        reset_leases()
        ha.spoke_hosts_fn = None


def _ws(ws_id="w1", **kwargs):
    host = Host.from_env()
    host.dir.mkdir(parents=True, exist_ok=True)
    if not host.workspace_exists(ws_id):
        host.create(ws_id)
    if kwargs:
        host.update_workspace(ws_id, **kwargs)
    return host.workspace(ws_id)


def _payload(ws, device_id=""):
    return ha._ws_hosts_payload(ws, {"device_id": device_id})


def _row(payload, needle):
    return next(
        row for row in payload["hosts"]
        if needle in (row.get("device_id"), row.get("host_id"))
        or needle in (row.get("aliases") or ())
    )


def _all_ids(payload):
    return {
        alias
        for row in payload["hosts"]
        for alias in ([str(row.get("device_id") or ""),
                       *(row.get("aliases") or ())])
    }


def test_admin_self_merges_into_member_credential_for_same_host():
    host = Host.from_env()
    local_host_id = str(host.host_id())
    devices.mint_device(
        device_id="dev-local", label="Workstation", host_id=local_host_id)
    ws = _ws(sync_policy="synced", sync_hosts=["dev-local"])

    out = _payload(ws)

    assert len(out["hosts"]) == 1
    row = out["hosts"][0]
    assert row["device_id"] == "dev-local"
    assert row["host_id"] == local_host_id
    assert row["label"] == "Workstation"
    assert row["self"] is True
    assert row["online"] is True
    assert row["status"] == "online"
    assert set(row["aliases"]) == {"dev-local", local_host_id}


def test_historical_owner_default_host_id_bind_to_member_wire_row():
    devices.mint_device(device_id="dev-a", label="Office", host_id="host-pc")
    ws = _ws(
        sync_policy="synced",
        sync_hosts=["dev-a"],
        default_host="host-pc",
        execution={"owner": "host-pc", "failover": "none", "lease_sec": 45},
    )

    out = _payload(ws)
    row = _row(out, "host-pc")

    assert row["device_id"] == "dev-a"
    assert row["host_id"] == "host-pc"
    assert row["role"] == "owner"
    assert {"dev-a", "host-pc"} <= set(row["aliases"])
    assert not any(h["device_id"] == "host-pc" for h in out["hosts"])
    assert ws.allows_device("dev-a") is True
    assert ws.allows_device("host-pc") is False


def test_paired_same_host_member_credentials_merge_connected_wire_wins():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["dev-a", "dev-z"])
    hub_leases().acquire("w1", "s-old", "dev-a", "r-old", ttl=45)
    hub_leases().acquire("w1", "s-new", "dev-z", "r-new", ttl=45)
    channel.hub().note_presence("dev-z", {"status": "busy", "caps": ["exec"]})
    link, _, _ = channel.hub().connect("dev-z")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        assert sum(h.get("host_id") == "host-pc" for h in out["hosts"]) == 1
        assert row["device_id"] == "dev-z"
        assert row["label"] == "new"
        assert row["online"] is True
        assert row["status"] == "busy"
        assert {lease["session"] for lease in row["leases"]} == {"s-old", "s-new"}
        assert set(row["aliases"]) == {"dev-a", "dev-z", "host-pc"}
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)

    offline = _payload(ws)
    row = _row(offline, "host-pc")
    assert row["device_id"] == "dev-a"  # deterministic lexical fallback
    assert row["online"] is False
    assert row["status"] == "offline"
    assert {lease["session"] for lease in row["leases"]} == {"s-old", "s-new"}


def test_member_host_id_alias_never_scopes_paired_credentials():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["host-pc"])
    link, _, _ = channel.hub().connect("dev-z")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        assert row["device_id"] == "host-pc"
        assert row["online"] is False
        assert row["status"] == "offline"
        assert row["aliases"] == ["host-pc"]
        assert "dev-a" not in _all_ids(out)
        assert "dev-z" not in _all_ids(out)
        # The payload explains the legacy row; it neither rewrites the exact
        # fan-out ACL nor admits the paired replacement credential.
        assert ws.allows_device("dev-z") is False
        assert ws.allows_device("host-pc") is True
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)


def test_owner_default_alias_does_not_expose_unscoped_credentials():
    devices.mint_device(device_id="dev-a", label="Office", host_id="host-pc")
    ws = _ws(
        sync_policy="synced",
        sync_hosts=[],
        default_host="host-pc",
        execution={"owner": "host-pc", "failover": "none", "lease_sec": 45},
    )

    link, _, _ = channel.hub().connect("dev-a")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        assert row["device_id"] == "host-pc"
        assert row["online"] is False
        assert row["aliases"] == ["host-pc"]
        assert "dev-a" not in _all_ids(out)
        assert ws.allows_device("dev-a") is False
        assert ws.allows_device("host-pc") is False
    finally:
        channel.hub().disconnect("dev-a", generation=link.generation)


def test_unscoped_same_host_credential_never_leaks_through_member_alias():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["dev-a"])
    link, _, _ = channel.hub().connect("dev-z")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        assert row["device_id"] == "dev-a"
        assert row["online"] is False
        assert set(row["aliases"]) == {"dev-a", "host-pc"}
        assert ws.allows_device("dev-z") is False
        assert ws.allows_device("dev-a") is True
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)


def test_distinct_unknowns_and_legacy_rows_stay_visible_and_separate():
    ws = _ws(
        sync_policy="synced",
        sync_hosts=["unknown-a", "unknown-b", "legacy-host"],
        execution={"owner": "unknown-a", "failover": "none", "lease_sec": 45},
    )

    out = _payload(ws)
    rows = {row["device_id"]: row for row in out["hosts"]}

    for device_id in ("unknown-a", "unknown-b", "legacy-host"):
        assert device_id in rows
        assert rows[device_id]["online"] is False
        assert rows[device_id]["status"] == "offline"
        assert rows[device_id]["aliases"] == [device_id]
    assert rows["unknown-a"]["role"] == "owner"
    assert rows["unknown-b"]["role"] == "member"


def test_spoke_relay_preserves_alias_fields_and_does_not_infer_fleet():
    ws = _ws(sync_policy="synced", sync_hosts=["dev-spoke"])
    hub_row = {
        "device_id": "dev-z",
        "host_id": "host-pc",
        "aliases": ["dev-a", "dev-z", "host-pc"],
        "label": "new",
        "role": "host",
        "self": False,
        "online": True,
        "via": "channel",
        "last_seen": 1,
        "status": "online",
        "leases": [],
    }
    hub_map = {
        "hub_offline": True,
        "self_device_id": "dev-spoke",
        "hosts": [hub_row],
    }

    out = ha._ws_hosts_payload(
        ws, {"device_id": ""}, spoke_hosts_fn=lambda _ws: dict(hub_map))

    relayed = next(row for row in out["hosts"] if row["device_id"] == "dev-z")
    assert relayed["aliases"] == ["dev-a", "dev-z", "host-pc"]
    assert relayed["self"] is False
    assert out["hub_offline"] is True
    assert any(row["device_id"] == "dev-spoke" and row["self"] for row in out["hosts"])


def test_unbound_registry_machines_never_enter_payload():
    devices.mint_device(device_id="dev-a", label="member", host_id="host-a")
    devices.mint_device(device_id="dev-other", label="other", host_id="host-other")
    ws = _ws(sync_policy="synced", sync_hosts=["dev-a"])

    out = _payload(ws)
    encoded_ids = {
        alias
        for row in out["hosts"]
        for alias in ([str(row.get("device_id") or ""), *(row.get("aliases") or ())])
    }

    assert "dev-other" not in encoded_ids
    assert "host-other" not in encoded_ids


def test_same_label_or_did_is_not_host_identity_evidence():
    same_did = "did:key:zSamePublicKeyForTest"
    devices.mint_device(
        device_id="dev-one", label="same", host_id="host-one",
        pubkey_did=same_did)
    devices.mint_device(
        device_id="dev-two", label="same", host_id="host-two",
        pubkey_did=same_did)
    ws = _ws(sync_policy="synced", sync_hosts=["dev-one", "dev-two"])

    out = _payload(ws)
    rows = [row for row in out["hosts"] if row["device_id"] in ("dev-one", "dev-two")]

    assert len(rows) == 2
    assert {row["host_id"] for row in rows} == {"host-one", "host-two"}
    assert all(set(row["aliases"]) == {row["device_id"], row["host_id"]} for row in rows)


def test_stale_replaced_credential_presence_does_not_override_live_wire_status():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["dev-a", "dev-z"])
    channel.hub().note_presence("dev-a", {"status": "busy"})
    link, _, _ = channel.hub().connect("dev-z")
    try:
        row = _row(_payload(ws), "host-pc")
        assert row["device_id"] == "dev-z"
        assert row["online"] is True
        assert row["status"] == "online"
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)


def test_self_host_id_never_scopes_replacement_credential():
    local_host_id = str(Host.from_env().host_id())
    devices.mint_device(device_id="dev-z", label="new", host_id=local_host_id)
    ws = _ws(sync_policy="synced", sync_hosts=[])
    link, _, _ = channel.hub().connect("dev-z")
    try:
        out = _payload(ws)
        row = _row(out, local_host_id)

        # The caller's legitimate local self row stays online, but the paired
        # replacement credential is neither selected nor disclosed.
        assert row["device_id"] == local_host_id
        assert row["self"] is True
        assert row["online"] is True
        assert row["aliases"] == [local_host_id]
        assert "dev-z" not in _all_ids(out)
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)


def test_explicit_owner_credential_merges_with_member_without_acl_access():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(
        sync_policy="synced",
        sync_hosts=["dev-a"],
        execution={"owner": "dev-z", "failover": "none", "lease_sec": 45},
    )
    link, _, _ = channel.hub().connect("dev-z")
    try:
        row = _row(_payload(ws), "host-pc")
        assert row["device_id"] == "dev-z"
        assert row["role"] == "owner"
        assert row["online"] is True
        assert set(row["aliases"]) == {"dev-a", "dev-z", "host-pc"}
        assert ws.allows_device("dev-z") is False
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)


def test_self_proving_host_id_still_never_admits_replacement():
    devices.mint_device(device_id="host-pc", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["host-pc"])
    link_z, _, _ = channel.hub().connect("dev-z")
    link_h, _, _ = channel.hub().connect("host-pc")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        # host-pc is itself the explicitly admitted channel id. The matching
        # canonical host_id does not promote unlisted dev-z, even when both
        # credentials are connected.
        assert row["device_id"] == "host-pc"
        assert row["online"] is True
        assert row["aliases"] == ["host-pc"]
        assert "dev-z" not in _all_ids(out)
    finally:
        channel.hub().disconnect("host-pc", generation=link_h.generation)
        channel.hub().disconnect("dev-z", generation=link_z.generation)


def test_caller_device_credential_is_explicit_self_evidence_not_acl_access():
    devices.mint_device(device_id="dev-a", label="member", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="caller", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["dev-a"])

    out = _payload(ws, device_id="dev-z")
    row = _row(out, "host-pc")

    # Selection stays deterministic; self affects presence, not fallback order.
    assert row["device_id"] == "dev-a"
    assert row["self"] is True
    assert row["online"] is True
    assert set(row["aliases"]) == {"dev-a", "dev-z", "host-pc"}
    assert ws.allows_device("dev-z") is False


def test_host_id_alias_annotates_explicit_member_without_admitting_sibling():
    devices.mint_device(device_id="dev-a", label="old", host_id="host-pc")
    devices.mint_device(device_id="dev-z", label="new", host_id="host-pc")
    ws = _ws(sync_policy="synced", sync_hosts=["host-pc", "dev-a"])
    link, _, _ = channel.hub().connect("dev-z")
    try:
        out = _payload(ws)
        row = _row(out, "host-pc")

        assert row["device_id"] == "dev-a"
        assert row["online"] is False
        assert set(row["aliases"]) == {"host-pc", "dev-a"}
        assert "dev-z" not in _all_ids(out)
    finally:
        channel.hub().disconnect("dev-z", generation=link.generation)
