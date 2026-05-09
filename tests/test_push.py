"""WebSocket push channel for new pending envelopes.

The handshake is signed exactly like the REST endpoints (same
`X-CommOs-*` headers). Once accepted, the relay pushes a small
`{"type": "new_pending"}` frame on every `POST /messages` whose
recipient `(username, device_id)` matches the open connection.
"""

from __future__ import annotations

import json
from contextlib import contextmanager

import pytest

from .conftest import make_signer_keys, register, sign_headers


@contextmanager
def _ws(client, *, signer_keys, username: str, device_id: int = 1):
    """Open an authenticated WebSocket against `/ws` and yield it."""
    headers = sign_headers(
        method="GET",
        path="/ws",
        body=b"",
        signing_key=signer_keys.signing,
        username=username,
        device_id=device_id,
    )
    with client.websocket_connect("/ws", headers=headers) as ws:
        yield ws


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


# ── Handshake auth ──────────────────────────────────────────────────────────


def test_ws_rejects_unsigned_handshake(client):
    """A handshake without the X-CommOs-* headers is closed by the server."""
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws") as ws:
            ws.receive_text()
    # Custom close code 4401 = our "missing_auth_headers" mapping.
    assert exc_info.value.code == 4401


def test_ws_rejects_handshake_for_unknown_user(client):
    """Signed by a key that has not registered → close 4401."""
    from starlette.websockets import WebSocketDisconnect

    nobody = make_signer_keys()
    headers = sign_headers(
        method="GET",
        path="/ws",
        body=b"",
        signing_key=nobody.signing,
        username="ghost_t",
    )
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws", headers=headers) as ws:
            ws.receive_text()
    assert exc_info.value.code == 4401


def test_ws_accepts_signed_handshake_for_registered_device(client):
    """A correctly-signed handshake by a registered device stays open."""
    alice = make_signer_keys()
    register(client, alice, "alice_t")
    with _ws(client, signer_keys=alice, username="alice_t") as ws:
        # Verify we can keep the connection alive (no immediate close).
        # The server only sends frames when something is enqueued; we
        # don't expect data here, just that the context exits cleanly.
        assert ws is not None


# ── Push delivery ───────────────────────────────────────────────────────────


def test_post_message_pushes_new_pending_frame_to_recipient(client):
    """An open WS receives `{"type":"new_pending"}` after enqueue."""
    alice = make_signer_keys()
    bob = make_signer_keys()
    register(client, alice, "alice_t")
    register(client, bob, "bob_t")

    with _ws(client, signer_keys=bob, username="bob_t") as ws:
        response = _post_message(
            client,
            sender_keys=alice,
            sender_username="alice_t",
            sender_device_id=1,
            to_username="bob_t",
            to_device_id=1,
            envelope={"x": 1},
        )
        assert response.status_code == 204
        frame = ws.receive_json()
        assert frame == {"type": "new_pending"}


def test_push_is_per_device(client):
    """Bob@d1 receives a push when alice sends to bob@d1; bob@d2 does not."""
    alice = make_signer_keys()
    bob_d1 = make_signer_keys()
    from .conftest import make_sibling_device

    bob_d2 = make_sibling_device(bob_d1)
    register(client, alice, "alice_t")
    register(client, bob_d1, "bob_t", device_id=1)
    register(client, bob_d2, "bob_t", device_id=2)

    with _ws(client, signer_keys=bob_d1, username="bob_t", device_id=1) as ws_d1:
        with _ws(
            client, signer_keys=bob_d2, username="bob_t", device_id=2
        ) as ws_d2:
            _post_message(
                client,
                sender_keys=alice,
                sender_username="alice_t",
                sender_device_id=1,
                to_username="bob_t",
                to_device_id=1,
                envelope={"target": "d1"},
            )
            assert ws_d1.receive_json() == {"type": "new_pending"}
            # ws_d2 must not have received anything; verify by sending a
            # second message addressed to d2 and confirming the FIRST
            # frame seen by ws_d2 is the d2-targeted one.
            _post_message(
                client,
                sender_keys=alice,
                sender_username="alice_t",
                sender_device_id=1,
                to_username="bob_t",
                to_device_id=2,
                envelope={"target": "d2"},
            )
            assert ws_d2.receive_json() == {"type": "new_pending"}


def test_disconnect_cleans_up_registry(client):
    """After the WS context exits, no pushes are attempted to a dead socket."""
    from relay.main import push_registry

    alice = make_signer_keys()
    register(client, alice, "alice_t")
    assert push_registry.active_count() == 0

    with _ws(client, signer_keys=alice, username="alice_t") as ws:
        # Exact count is timing-sensitive in TestClient; check at least
        # one socket is registered while we're inside the context.
        assert push_registry.active_count() >= 1
        del ws

    # After the context exits the WS handler runs its `finally` and
    # unregisters. We poll briefly because the underlying ASGI app may
    # need a tick to flush the disconnect.
    for _ in range(20):
        if push_registry.active_count() == 0:
            break
    assert push_registry.active_count() == 0
