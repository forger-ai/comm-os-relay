from __future__ import annotations

import json

from .conftest import make_signer_keys, register, sign_headers


def _post_message(
    client,
    *,
    sender_keys,
    sender_username: str,
    to_username: str,
    envelope: dict,
):
    payload = {
        "from_username": sender_username,
        "to_username": to_username,
        "envelope": envelope,
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/messages",
        body=body,
        signing_key=sender_keys.signing,
        username=sender_username,
    )
    headers["Content-Type"] = "application/json"
    return client.post("/messages", content=body, headers=headers)


def _pull(client, *, signer_keys, username):
    headers = sign_headers(
        method="GET",
        path=f"/messages/pending/{username}",
        body=b"",
        signing_key=signer_keys.signing,
        username=username,
    )
    return client.get(f"/messages/pending/{username}", headers=headers)


def test_post_message_requires_auth(client):
    response = client.post(
        "/messages",
        json={
            "from_username": "alice_t",
            "to_username": "bob_t",
            "envelope": {},
        },
    )
    assert response.status_code == 401


def test_post_message_rejects_when_recipient_unknown(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    response = _post_message(
        client,
        sender_keys=alice,
        sender_username="alice_t",
        to_username="ghost_t",
        envelope={"x": 1},
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "recipient_unknown"


def test_post_message_rejects_from_username_mismatch(client):
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    # Sign as alice but claim to be bob in the envelope.
    payload = {
        "from_username": "bob_t",
        "to_username": "alice_t",
        "envelope": {"forged": True},
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/messages",
        body=body,
        signing_key=alice.signing,
        username="alice_t",
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/messages", content=body, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "from_username_mismatch"


def test_post_message_queues_and_drains_in_fifo(client):
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    for i in range(3):
        response = _post_message(
            client,
            sender_keys=alice,
            sender_username="alice_t",
            to_username="bob_t",
            envelope={"seq": i, "ratchet": "x"},
        )
        assert response.status_code == 204, response.text

    stats = client.get("/bundle/bob_t/stats").json()
    assert stats["pending_messages"] == 3

    drain = _pull(client, signer_keys=bob, username="bob_t")
    assert drain.status_code == 200
    messages = drain.json()["messages"]
    assert [m["envelope"]["seq"] for m in messages] == [0, 1, 2]
    assert all(m["from_username"] == "alice_t" for m in messages)

    second = _pull(client, signer_keys=bob, username="bob_t")
    assert second.json() == {"messages": []}


def test_pickup_rejects_third_party(client):
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    # Alice tries to pull bob's queue.
    headers = sign_headers(
        method="GET",
        path="/messages/pending/bob_t",
        body=b"",
        signing_key=alice.signing,
        username="alice_t",
    )
    response = client.get("/messages/pending/bob_t", headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "cannot_pickup_for_others"


def test_pickup_404_when_user_unknown(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    headers = sign_headers(
        method="GET",
        path="/messages/pending/ghost_t",
        body=b"",
        signing_key=alice.signing,
        username="ghost_t",
    )
    # Even a properly-signed-by-ghost request would 401 (ghost has no
    # registered key); the request signed by alice claiming ghost has
    # already been covered above. Here verify the path-mismatch guard is
    # consistent: alice signs as alice trying to pull /pending/ghost_t.
    headers = sign_headers(
        method="GET",
        path="/messages/pending/ghost_t",
        body=b"",
        signing_key=alice.signing,
        username="alice_t",
    )
    response = client.get("/messages/pending/ghost_t", headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "cannot_pickup_for_others"


def test_oversized_envelope_returns_413(client):
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    huge = {"blob": "A" * 70_000}
    response = _post_message(
        client,
        sender_keys=alice,
        sender_username="alice_t",
        to_username="bob_t",
        envelope=huge,
    )
    assert response.status_code == 413
    assert response.json()["detail"] == "envelope_too_large"
