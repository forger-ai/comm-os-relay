from __future__ import annotations

from .conftest import make_signer_keys, register, sign_headers


def _post_blob(client, *, signer_keys, sender_username: str, payload: bytes):
    headers = sign_headers(
        method="POST",
        path="/blob",
        body=payload,
        signing_key=signer_keys.signing,
        username=sender_username,
    )
    headers["Content-Type"] = "application/octet-stream"
    return client.post("/blob", content=payload, headers=headers)


def _get_blob(client, *, signer_keys, sender_username: str, blob_id: str):
    headers = sign_headers(
        method="GET",
        path=f"/blob/{blob_id}",
        body=b"",
        signing_key=signer_keys.signing,
        username=sender_username,
    )
    return client.get(f"/blob/{blob_id}", headers=headers)


def test_upload_blob_requires_auth(client):
    response = client.post(
        "/blob",
        content=b"hello",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 401


def test_blob_round_trip(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")

    payload = b"some random ciphertext bytes"
    upload = _post_blob(
        client, signer_keys=alice, sender_username="alice_t", payload=payload
    )
    assert upload.status_code == 201, upload.text
    blob_id = upload.json()["blob_id"]
    assert upload.json()["size"] == len(payload)

    download = _get_blob(
        client, signer_keys=alice, sender_username="alice_t", blob_id=blob_id
    )
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/octet-stream"
    assert download.content == payload


def test_blob_404_for_unknown_id(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    response = _get_blob(
        client,
        signer_keys=alice,
        sender_username="alice_t",
        blob_id="nonexistent-blob",
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "blob_not_found"


def test_blob_empty_upload_rejected(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    response = _post_blob(
        client, signer_keys=alice, sender_username="alice_t", payload=b""
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "empty_blob"


def test_blob_too_large_rejected(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    huge = b"\x00" * (50 * 1024 * 1024 + 1)
    response = _post_blob(
        client, signer_keys=alice, sender_username="alice_t", payload=huge
    )
    assert response.status_code == 413
    assert response.json()["detail"] == "blob_too_large"


def test_blob_download_works_for_any_authed_user(client):
    """The relay does not gate downloads — the AEAD key is the gate."""
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    upload = _post_blob(
        client,
        signer_keys=alice,
        sender_username="alice_t",
        payload=b"shared ciphertext",
    )
    blob_id = upload.json()["blob_id"]

    # Bob, signed in as bob_t, can fetch the bytes.
    download = _get_blob(
        client, signer_keys=bob, sender_username="bob_t", blob_id=blob_id
    )
    assert download.status_code == 200
    assert download.content == b"shared ciphertext"
