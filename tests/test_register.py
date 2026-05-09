from __future__ import annotations

import json

from nacl.signing import SigningKey

from .conftest import (
    build_bundle_payload,
    make_signer_keys,
    register,
    sign_headers,
)


def test_health_returns_ok(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_register_with_valid_signature_returns_204(client):
    keys = make_signer_keys()
    register(client, keys, "alice_t")
    stats = client.get("/bundle/alice_t/stats")
    assert stats.status_code == 200
    assert stats.json()["remaining_one_time_prekeys"] == 1


def test_register_without_auth_returns_401(client):
    keys = make_signer_keys()
    payload = build_bundle_payload("alice_t", keys)
    response = client.post("/register", json=payload)
    assert response.status_code == 401
    assert response.json()["detail"] == "missing_auth_headers"


def test_register_with_garbage_signature_returns_401(client):
    keys = make_signer_keys()
    payload = build_bundle_payload("alice_t", keys)
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=keys.signing,
        username="alice_t",
    )
    headers["X-CommOs-Signature"] = "deadbeef"
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"] == "signature_invalid"


def test_register_with_username_mismatch_in_header_returns_403(client):
    keys = make_signer_keys()
    payload = build_bundle_payload("alice_t", keys)
    body = json.dumps(payload).encode("utf-8")
    # Sign as "alice_t" but assert "bob_t" in the header.
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=keys.signing,
        username="bob_t",
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 403
    assert response.json()["detail"] == "username_mismatch"


def test_register_rebinding_with_different_key_returns_409(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")

    eve = make_signer_keys()
    payload = build_bundle_payload("alice_t", eve)
    body = json.dumps(payload).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=eve.signing,
        username="alice_t",
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 409
    assert response.json()["detail"] == "username_already_bound_to_different_key"


def test_register_idempotent_with_same_key(client):
    alice = make_signer_keys()
    # First publication: 1 OPK.
    register(client, alice, "alice_t")
    # Second publication: 4 new OPKs with new key_ids.
    second = build_bundle_payload(
        "alice_t",
        alice,
        one_time_prekeys=[
            (i, b"\xaa" * 32) for i in range(2, 6)
        ],
    )
    body = json.dumps(second).encode("utf-8")
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=alice.signing,
        username="alice_t",
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    assert response.status_code == 204
    stats = client.get("/bundle/alice_t/stats").json()
    assert stats["remaining_one_time_prekeys"] == 5
