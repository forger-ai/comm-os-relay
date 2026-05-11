"""Multi-device addressing on the relay (Phase A).

These tests exercise the per-device wire format introduced in v0.7.0:
two devices for the same username register distinct bundles, peers can
enumerate them via /bundles/{username}, messages route to a specific
device, and pull only drains the asserting device's queue.
"""

from __future__ import annotations

import json

from .conftest import (
    build_bundle_payload,
    make_sibling_device,
    make_signer_keys,
    register,
    sign_headers,
)


def _post_message(
    client,
    *,
    sender_keys,
    sender_username: str,
    sender_device_id: int,
    to_username: str,
    to_device_id: int,
    envelope: dict,
):
    payload = {
        "from_username": sender_username,
        "from_device_id": sender_device_id,
        "to_username": to_username,
        "to_device_id": to_device_id,
        "envelope": envelope,
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/messages",
        body=body,
        signing_key=sender_keys.signing,
        username=sender_username,
        device_id=sender_device_id,
    )
    headers["Content-Type"] = "application/json"
    return client.post("/messages", content=body, headers=headers)


def _pull(client, *, signer_keys, username: str, device_id: int):
    headers = sign_headers(
        method="GET",
        path=f"/messages/pending/{username}",
        body=b"",
        signing_key=signer_keys.signing,
        username=username,
        device_id=device_id,
    )
    return client.get(f"/messages/pending/{username}", headers=headers)


def test_two_devices_same_user_register_independently(client):
    """Each device of the same user has its own bundle and OPK pool."""
    alice_d1 = make_signer_keys()
    alice_d2 = make_sibling_device(alice_d1)
    register(
        client,
        alice_d1,
        "alice_t",
        device_id=1,
        one_time_prekeys=[(11, b"\xa1" * 32)],
    )
    register(
        client,
        alice_d2,
        "alice_t",
        device_id=2,
        one_time_prekeys=[(21, b"\xb2" * 32)],
    )

    # Default device_id=1 returns the first device's bundle.
    primary = client.get("/bundle/alice_t").json()
    assert primary["device_id"] == 1
    assert primary["signing_public_key"] == alice_d1.signing_public_hex
    assert primary["one_time_prekey"]["key_id"] == 11

    # ?device_id=2 returns the second device. Sibling devices share the
    # signing key (same BIP39 seed) but have distinct OPK pools.
    secondary = client.get("/bundle/alice_t?device_id=2").json()
    assert secondary["device_id"] == 2
    assert secondary["signing_public_key"] == alice_d1.signing_public_hex
    assert secondary["one_time_prekey"]["key_id"] == 21


def test_bundles_endpoint_lists_all_devices(client):
    alice_d1 = make_signer_keys()
    alice_d2 = make_sibling_device(alice_d1)
    register(client, alice_d1, "alice_t", device_id=1)
    register(client, alice_d2, "alice_t", device_id=2)

    response = client.get("/bundles/alice_t")
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice_t"
    devices = sorted(b["device_id"] for b in body["bundles"])
    assert devices == [1, 2]
    by_device = {b["device_id"]: b for b in body["bundles"]}
    # Both sibling devices share the same signing pubkey (same seed).
    assert by_device[1]["signing_public_key"] == alice_d1.signing_public_hex
    assert by_device[2]["signing_public_key"] == alice_d1.signing_public_hex


def test_bundles_endpoint_404_for_unknown_user(client):
    response = client.get("/bundles/ghost_t")
    assert response.status_code == 404


def test_message_addressed_to_device_id_only_drains_for_that_device(client):
    """Messages to alice_t:1 must not appear in alice_t:2's queue."""
    alice_d1 = make_signer_keys()
    alice_d2 = make_sibling_device(alice_d1)
    bob = make_signer_keys()
    register(client, alice_d1, "alice_t", device_id=1)
    register(client, alice_d2, "alice_t", device_id=2)
    register(client, bob, "bob_t", device_id=1)

    # Bob sends a message to alice's device 1 only.
    response = _post_message(
        client,
        sender_keys=bob,
        sender_username="bob_t",
        sender_device_id=1,
        to_username="alice_t",
        to_device_id=1,
        envelope={"target": "d1"},
    )
    assert response.status_code == 204

    # Device 2 pulls — sees nothing.
    drain_d2 = _pull(client, signer_keys=alice_d2, username="alice_t", device_id=2)
    assert drain_d2.status_code == 200
    assert drain_d2.json() == {"messages": []}

    # Device 1 pulls — gets the message.
    drain_d1 = _pull(client, signer_keys=alice_d1, username="alice_t", device_id=1)
    assert drain_d1.status_code == 200
    body = drain_d1.json()
    assert len(body["messages"]) == 1
    assert body["messages"][0]["envelope"] == {"target": "d1"}
    assert body["messages"][0]["from_username"] == "bob_t"
    assert body["messages"][0]["from_device_id"] == 1


def test_message_to_unregistered_device_returns_404(client):
    """Posting to a device that has not registered yields recipient_unknown."""
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t", device_id=1)
    register(client, bob, "bob_t", device_id=1)

    response = _post_message(
        client,
        sender_keys=bob,
        sender_username="bob_t",
        sender_device_id=1,
        to_username="alice_t",
        to_device_id=7,  # never registered
        envelope={"x": 1},
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "recipient_unknown"


def test_post_message_rejects_from_device_id_mismatch(client):
    """A device 1 signature claiming from_device_id=2 must be rejected."""
    alice_d1 = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice_d1, "alice_t", device_id=1)
    register(client, bob, "bob_t", device_id=1)

    payload = {
        "from_username": "alice_t",
        "from_device_id": 2,
        "to_username": "bob_t",
        "to_device_id": 1,
        "envelope": {"forged": True},
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/messages",
        body=body,
        signing_key=alice_d1.signing,
        username="alice_t",
        device_id=1,
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/messages", content=body, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "from_device_id_mismatch"


def test_register_rejects_device_id_mismatch_between_header_and_body(client):
    """Header device_id must match the body's device_id."""
    alice_d1 = make_signer_keys()
    payload = {
        "username": "alice_t",
        "device_id": 2,  # claims device 2
        "display_name": "Alice T",
        "registration_id": 1,
        "identity_public_key": alice_d1.identity_public_hex,
        "signing_public_key": alice_d1.signing_public_hex,
        "signed_prekey": {
            "key_id": 1,
            "public_key": bytes(alice_d1.spk_priv.public_key).hex(),
            "signature": alice_d1.signing.sign(
                bytes(alice_d1.spk_priv.public_key)
            ).signature.hex(),
        },
        "one_time_prekeys": [
            {"key_id": 1, "public_key": bytes(alice_d1.opk_priv.public_key).hex()}
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=alice_d1.signing,
        username="alice_t",
        device_id=1,  # header says device 1
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "device_id_mismatch"


def test_pull_only_drains_authenticating_devices_queue(client):
    """A device cannot pull another device's pending queue, even on its own user."""
    alice_d1 = make_signer_keys()
    alice_d2 = make_sibling_device(alice_d1)
    bob = make_signer_keys()
    register(client, alice_d1, "alice_t", device_id=1)
    register(client, alice_d2, "alice_t", device_id=2)
    register(client, bob, "bob_t", device_id=1)

    # Bob sends one message to each of alice's devices.
    _post_message(
        client,
        sender_keys=bob,
        sender_username="bob_t",
        sender_device_id=1,
        to_username="alice_t",
        to_device_id=1,
        envelope={"to": "d1"},
    )
    _post_message(
        client,
        sender_keys=bob,
        sender_username="bob_t",
        sender_device_id=1,
        to_username="alice_t",
        to_device_id=2,
        envelope={"to": "d2"},
    )

    # Each device drains only its own queue.
    drain_d1 = _pull(client, signer_keys=alice_d1, username="alice_t", device_id=1)
    drain_d2 = _pull(client, signer_keys=alice_d2, username="alice_t", device_id=2)
    assert [m["envelope"] for m in drain_d1.json()["messages"]] == [{"to": "d1"}]
    assert [m["envelope"] for m in drain_d2.json()["messages"]] == [{"to": "d2"}]


def test_register_second_device_with_same_signing_key_succeeds(client):
    """Linking a second device under the same identity is the supported path.

    Both devices share the same signing pubkey because the user shares
    the BIP39 seed across machines. The relay accepts because the key
    matches what's already on file for that username.
    """
    alice = make_signer_keys()
    register(client, alice, "alice_t", device_id=1)
    register(client, alice, "alice_t", device_id=2)

    devices = client.get("/bundles/alice_t").json()["bundles"]
    pubkeys = {b["signing_public_key"] for b in devices}
    assert pubkeys == {alice.signing_public_hex}
    assert sorted(b["device_id"] for b in devices) == [1, 2]


def test_register_second_device_with_different_key_rejected(client):
    """An attacker cannot claim a new device_id under a victim's username.

    Eve learns alice's username and tries to register alice@2 with her
    own signing key. Without this gate her bundle would appear in
    `/bundles/alice_t` and peers might encrypt to it.
    """
    alice = make_signer_keys()
    eve = make_signer_keys()
    register(client, alice, "alice_t", device_id=1)
    payload = build_bundle_payload("alice_t", eve, device_id=2)
    body = _json_bytes_inline(payload)
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=eve.signing,
        username="alice_t",
        device_id=2,
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 409
    assert response.json()["detail"] == "username_signing_key_mismatch"


def _json_bytes_inline(payload):
    """Local clone of conftest._json_bytes for use inside this module."""
    import json as _json

    return _json.dumps(payload).encode("utf-8")


def test_stats_default_to_device_one_when_unspecified(client):
    """/bundle/{u}/stats without ?device_id reports device 1's pool."""
    alice_d1 = make_signer_keys()
    alice_d2 = make_sibling_device(alice_d1)
    register(
        client,
        alice_d1,
        "alice_t",
        device_id=1,
        one_time_prekeys=[(1, b"\x01" * 32), (2, b"\x02" * 32)],
    )
    register(
        client,
        alice_d2,
        "alice_t",
        device_id=2,
        one_time_prekeys=[(11, b"\xaa" * 32)],
    )

    default_stats = client.get("/bundle/alice_t/stats").json()
    assert default_stats["remaining_one_time_prekeys"] == 2

    d2_stats = client.get("/bundle/alice_t/stats?device_id=2").json()
    assert d2_stats["remaining_one_time_prekeys"] == 1
