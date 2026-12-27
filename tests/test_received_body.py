"""The handler keeps the request bytes the sender signed."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest

from agents_relay import http_adapter


@pytest.mark.parametrize("read", [
    lambda handler: http_adapter._read_json_body(handler)[0],
    lambda handler: next(
        cls for cls in vars(http_adapter).values()
        if isinstance(cls, type) and "_read_json" in vars(cls)
    )._read_json(handler),
])
def test_changing_the_parsed_body_leaves_the_received_bytes(read) -> None:
    raw = json.dumps({"message": "hi", "user_id": "sender"}).encode()
    handler = SimpleNamespace(headers={"Content-Length": str(len(raw))}, rfile=io.BytesIO(raw))
    body = read(handler)
    body["user_id"] = "receiver"
    assert json.loads(handler.received_body)["user_id"] == "sender"
