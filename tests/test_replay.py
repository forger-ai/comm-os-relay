from __future__ import annotations

import json
import time

from .conftest import (
    build_bundle_payload,
    make_signer_keys,
    register,
    sign_headers,
)


def test_replayed_nonce_rejected(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    bob = make_signer_keys()
    register(client, bob, "bob_t")

    payload = {
        "from_username": "alice_t",
        "to_username": "bob_t",
        "envelope": {"seq": 1},
    }
    body = json.dumps(payload).encode("utf-8")
    timestamp = int(time.time())
    nonce = "f" * 32

    headers = sign_headers(
        method="POST",
        path="/messages",
        body=body,
        signing_key=alice.signing,
        username="alice_t",
        timestamp=timestamp,
        nonce=nonce,
    )
    headers["Content-Type"] = "application/json"
    first = client.post("/messages", content=body, headers=headers)
    assert first.status_code == 204

    # Replay exact same headers + body.
    second = client.post("/messages", content=body, headers=headers)
    assert second.status_code == 401
    assert second.json()["detail"] == "replay_detected"


def test_stale_timestamp_rejected(client):
    alice = make_signer_keys()
    payload = build_bundle_payload("alice_t", alice)
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=alice.signing,
        username="alice_t",
        timestamp=int(time.time()) - 10_000,  # > 5 minutes ago
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"] == "timestamp_skew"
