"""ChannelClient control-outbox priority tests."""

import queue
import threading
import time

from agents_relay.channel_client import ChannelClient


def _bare_client() -> ChannelClient:
    client = ChannelClient.__new__(ChannelClient)
    client.device_id = "dev-test"
    client._outbox = queue.Queue(maxsize=512)
    client._control_outbox = queue.Queue(maxsize=2048)
    client._outbox_ready = threading.Event()
    client._stop = threading.Event()
    return client


def test_control_frames_survive_bulk_flood_and_post_first(monkeypatch):
    client = _bare_client()
    posted = []

    def fake_post(batch):
        posted.append(list(batch))
        client._stop.set()
        return True

    monkeypatch.setattr(client, "_post_send", fake_post)

    for i in range(600):
        client.send("op", {"i": i})
    client.send("ack", {"seq": 1})
    client.send("user:ack", {"seq": 2})

    assert client._outbox.qsize() == 512
    assert client._control_outbox.qsize() == 2

    sender = threading.Thread(target=client._sender, daemon=True)
    sender.start()
    sender.join(timeout=2.0)

    assert not sender.is_alive()
    assert posted
    assert [frame["kind"] for frame in posted[0][:2]] == ["ack", "user:ack"]
    assert posted[0][2]["kind"] == "op"
    assert sum(frame["kind"] in ("ack", "user:ack") for batch in posted for frame in batch) == 2


def test_sender_delivers_ack_promptly_when_bulk_outbox_is_empty(monkeypatch):
    client = _bare_client()
    posted = []
    posted_event = threading.Event()

    def fake_post(batch):
        posted.append(list(batch))
        posted_event.set()
        client._stop.set()
        return True

    monkeypatch.setattr(client, "_post_send", fake_post)
    sender = threading.Thread(target=client._sender, daemon=True)
    started = time.monotonic()
    sender.start()
    time.sleep(0.05)

    client.send("ack", {"seq": 1})

    assert posted_event.wait(timeout=0.7)
    assert time.monotonic() - started < 0.7
    sender.join(timeout=2.0)
    assert not sender.is_alive()
    assert posted[0][0]["kind"] == "ack"


def test_only_the_newest_sync_batch_waits_and_control_does_not(monkeypatch):
    """The same unacknowledged batch was queued on every change until the queue was full."""
    client = _bare_client()
    client._sync_slots = {}
    client._sync_ready = threading.Event()
    sent, release = [], threading.Event()

    def fake_post(msgs, timeout=15):
        if msgs[0]["payload"].get("batch_cursor"):
            release.wait(5)
        sent.append([m["payload"] for m in msgs])
        return True

    monkeypatch.setattr(client, "_post_send", fake_post)
    for cursor in range(1, 2001):
        client.send("op", {"ws": "a", "batch_cursor": cursor, "envelopes": []})
    client.send("op", {"ws": "b", "batch_cursor": 7, "envelopes": []})
    client.send("op", {"ws": "a", "kind": "run.started"})
    threads = [threading.Thread(target=t, daemon=True) for t in (client._sender, client._sync_sender)]
    for t in threads:
        t.start()
    deadline = time.time() + 5
    while not sent and time.time() < deadline:
        time.sleep(0.01)
    assert sent == [[{"ws": "a", "kind": "run.started"}]]
    release.set()
    while len(sent) < 3 and time.time() < deadline:
        time.sleep(0.01)
    client._stop.set()
    assert [batch[0]["batch_cursor"] for batch in sent[1:]] == [2000, 7]


def test_failed_sync_batch_yields_to_a_newer_one(monkeypatch):
    client = _bare_client()
    client._sync_slots = {}
    client._sync_ready = threading.Event()
    monkeypatch.setattr("agents_relay.channel_client._SYNC_RETRY_MIN", 0.01)
    seen = []

    def fake_post(msgs, timeout=15):
        seen.append(msgs[0]["payload"]["batch_cursor"])
        if len(seen) == 1:
            client.send("op", {"ws": "a", "batch_cursor": 2, "envelopes": []})
            return False
        client._stop.set()
        return True

    monkeypatch.setattr(client, "_post_send", fake_post)
    client.send("op", {"ws": "a", "batch_cursor": 1, "envelopes": []})
    client._sync_sender()
    assert seen == [1, 2]
