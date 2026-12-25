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
