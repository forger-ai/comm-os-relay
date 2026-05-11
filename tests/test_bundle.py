from __future__ import annotations

from .conftest import make_signer_keys, register


def test_fetch_bundle_404_for_unknown_user(client):
    response = client.get("/bundle/ghost_t")
    assert response.status_code == 404
    assert response.json()["detail"] == "bundle_not_found"


def test_fetch_bundle_returns_published_data(client):
    alice = make_signer_keys()
    payload = register(client, alice, "alice_t")

    response = client.get("/bundle/alice_t")
    assert response.status_code == 200
    body = response.json()
    assert body["username"] == "alice_t"
    assert body["identity_public_key"] == payload["identity_public_key"]
    assert body["signing_public_key"] == payload["signing_public_key"]
    assert body["signed_prekey"] == payload["signed_prekey"]
    assert body["one_time_prekey"] == payload["one_time_prekeys"][0]


def test_fetch_bundle_consumes_one_opk_per_call(client):
    alice = make_signer_keys()
    register(
        client,
        alice,
        "alice_t",
        one_time_prekeys=[
            (1, b"\xa1" * 32),
            (2, b"\xa2" * 32),
            (3, b"\xa3" * 32),
        ],
    )

    keys = []
    for _ in range(3):
        body = client.get("/bundle/alice_t").json()
        keys.append(body["one_time_prekey"]["key_id"])

    assert keys == [1, 2, 3]
    assert client.get("/bundle/alice_t/stats").json()["remaining_one_time_prekeys"] == 0

    drained = client.get("/bundle/alice_t").json()
    assert drained["one_time_prekey"] is None


def test_bundle_reads_are_rate_limited(client):
    alice = make_signer_keys()
    register(client, alice, "alice_t")

    statuses = []
    for _ in range(35):
        statuses.append(client.get("/bundle/alice_t/stats").status_code)

    assert statuses.count(200) == 30
    assert statuses.count(429) == 5
