from __future__ import annotations

import json
import logging
from pathlib import Path

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)

from relay.auth import (
    DEFAULT_DEVICE_ID,
    REPLAY_WINDOW_SECONDS,
    AuthenticatedSender,
    verify_canonical,
    verify_request,
)
from relay.db import _DEFAULT_DB_PATH, init_db
from relay.push import ConnectionRegistry
from relay.rate_limit import rate_limit_bundle_read
from relay.store import BlobStore, BundleStore, MessageQueue, ReplayCache
from relay.wire import (
    MAX_BLOB_BYTES,
    MAX_ENVELOPE_BYTES,
    BlobUploadResponse,
    FetchedBundle,
    FetchedBundleList,
    PendingMessagesResponse,
    QueueMessage,
    RegisterBundle,
)

log = logging.getLogger(__name__)

app = FastAPI(
    title="CommOs Relay",
    version="0.8.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

bundle_store = BundleStore()
message_queue = MessageQueue()
replay_cache = ReplayCache(window_seconds=REPLAY_WINDOW_SECONDS)
blob_store = BlobStore(_DEFAULT_DB_PATH.parent / "blobs")
push_registry = ConnectionRegistry()


@app.on_event("startup")
def _on_startup() -> None:
    init_db()


async def _resolve_signing_pubkey(username: str, device_id: int) -> bytes | None:
    stored = bundle_store.get(username, device_id)
    if stored is None:
        return None
    return bytes.fromhex(stored.bundle.signing_public_key)


async def authenticate(request: Request) -> AuthenticatedSender:
    return await verify_request(
        request,
        replay_cache=replay_cache,
        resolve_signing_pubkey=_resolve_signing_pubkey,
    )


def _to_fetched(bundle: RegisterBundle, otpk) -> FetchedBundle:
    return FetchedBundle(
        username=bundle.username,
        device_id=bundle.device_id,
        display_name=bundle.display_name,
        registration_id=bundle.registration_id,
        identity_public_key=bundle.identity_public_key,
        signing_public_key=bundle.signing_public_key,
        signed_prekey=bundle.signed_prekey,
        one_time_prekey=otpk,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/register", status_code=status.HTTP_204_NO_CONTENT)
async def register(bundle: RegisterBundle, request: Request) -> None:
    expected_pubkey = bytes.fromhex(bundle.signing_public_key)
    asserted = await verify_request(
        request,
        replay_cache=replay_cache,
        resolve_signing_pubkey=_resolve_signing_pubkey,
        expected_signing_pubkey=expected_pubkey,
    )
    if asserted.username != bundle.username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="username_mismatch",
        )
    if asserted.device_id != bundle.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="device_id_mismatch",
        )

    existing = bundle_store.get(bundle.username, bundle.device_id)
    if (
        existing is not None
        and existing.bundle.signing_public_key != bundle.signing_public_key
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_already_bound_to_different_key",
        )

    # Multi-device security gate: every device under a single username
    # must share the same Ed25519 signing key. This is what makes a
    # device_id a routing label rather than a forgery vector — without
    # this check Eve could register `alice@99` with her own key and
    # peers calling `/bundles/alice` would happily encrypt to her.
    siblings = bundle_store.list_devices(bundle.username)
    for sibling in siblings:
        if sibling.bundle.device_id == bundle.device_id:
            continue
        if sibling.bundle.signing_public_key != bundle.signing_public_key:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="username_signing_key_mismatch",
            )

    bundle_store.upsert(bundle)


@app.get(
    "/bundle/{username}",
    response_model=FetchedBundle,
    dependencies=[Depends(rate_limit_bundle_read)],
)
def fetch_bundle(
    username: str,
    device_id: int = DEFAULT_DEVICE_ID,
) -> FetchedBundle:
    """Return the bundle for a single device.

    `device_id` defaults to 1 (the legacy single-device assumption); for
    multi-device clients pass `?device_id=N` or call `/bundles/{username}`
    to enumerate every registered device.
    """
    stored = bundle_store.get(username, device_id)
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )

    one_time = bundle_store.consume_one_time_prekey(username, device_id)
    return _to_fetched(stored.bundle, one_time)


@app.get(
    "/bundles/{username}",
    response_model=FetchedBundleList,
    dependencies=[Depends(rate_limit_bundle_read)],
)
def fetch_bundles(username: str) -> FetchedBundleList:
    """Return every registered device's bundle for `username`.

    Each device contributes a separate one-time pre-key consumption, so
    fan-out callers can encrypt independently to every device.
    """
    devices = bundle_store.list_devices(username)
    if not devices:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )
    fetched: list[FetchedBundle] = []
    for view in devices:
        one_time = bundle_store.consume_one_time_prekey(
            view.bundle.username, view.bundle.device_id
        )
        fetched.append(_to_fetched(view.bundle, one_time))
    return FetchedBundleList(username=username, bundles=fetched)


@app.get(
    "/bundle/{username}/stats",
    dependencies=[Depends(rate_limit_bundle_read)],
)
def bundle_stats(
    username: str,
    device_id: int = DEFAULT_DEVICE_ID,
) -> dict[str, int]:
    if bundle_store.get(username, device_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )
    return {
        "remaining_one_time_prekeys": bundle_store.remaining_one_time_prekeys(
            username, device_id
        ),
        "pending_messages": message_queue.pending_count(username, device_id),
    }


@app.post("/messages", status_code=status.HTTP_204_NO_CONTENT)
async def queue_message(
    message: QueueMessage,
    asserted: AuthenticatedSender = Depends(authenticate),
) -> None:
    if asserted.username != message.from_username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_username_mismatch",
        )
    if asserted.device_id != message.from_device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_device_id_mismatch",
        )
    if bundle_store.get(message.to_username, message.to_device_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="recipient_unknown",
        )
    serialized = json.dumps(message.envelope).encode("utf-8")
    if len(serialized) > MAX_ENVELOPE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="envelope_too_large",
        )
    message_queue.enqueue(message)

    # Best-effort push to any open WebSocket connection for the
    # recipient. Receivers without a live socket fall back to polling
    # `/messages/pending/{username}` — the queued StoredPendingMessage
    # is the source of truth either way.
    await push_registry.notify(
        message.to_username,
        message.to_device_id,
        {"type": "new_pending"},
    )


@app.get("/messages/pending/{username}", response_model=PendingMessagesResponse)
async def fetch_pending(
    username: str,
    asserted: AuthenticatedSender = Depends(authenticate),
) -> PendingMessagesResponse:
    if asserted.username != username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="cannot_pickup_for_others",
        )
    if bundle_store.get(username, asserted.device_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )
    return PendingMessagesResponse(
        messages=message_queue.drain(username, asserted.device_id)
    )


# ── Encrypted blob storage ──────────────────────────────────────────────────


@app.post(
    "/blob",
    response_model=BlobUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_blob(
    request: Request,
    asserted: AuthenticatedSender = Depends(authenticate),
) -> BlobUploadResponse:
    payload = await request.body()
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="empty_blob",
        )
    if len(payload) > MAX_BLOB_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="blob_too_large",
        )
    record = blob_store.put(asserted.username, payload)
    return BlobUploadResponse(blob_id=record.id, size=record.size)


@app.get("/blob/{blob_id}")
async def download_blob(
    blob_id: str,
    asserted: AuthenticatedSender = Depends(authenticate),
) -> Response:
    view = blob_store.get(blob_id)
    if view is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="blob_not_found",
        )
    return Response(
        content=view.payload,
        media_type="application/octet-stream",
    )


# ── Real-time push channel ──────────────────────────────────────────────────


@app.websocket("/ws")
async def push_socket(websocket: WebSocket) -> None:
    """Long-lived push channel for a single device.

    The handshake is signed with the same `X-CommOs-*` headers as REST
    requests (canonical input is `GET /ws` with empty body). On a
    successful handshake the connection is registered against
    `(username, device_id)`; the relay then pushes
    `{"type": "new_pending"}` whenever a new envelope is enqueued for
    that exact device.

    Clients are not expected to send anything on the WS — but we drain
    any incoming text/binary frames as a no-op so the connection stays
    live and the framework's keep-alive ping/pong works as expected.
    """
    headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in websocket.headers.raw}

    try:
        asserted = await verify_canonical(
            method="GET",
            path=websocket.url.path,
            headers=headers,
            body=b"",
            replay_cache=replay_cache,
            resolve_signing_pubkey=_resolve_signing_pubkey,
        )
    except HTTPException as error:
        await websocket.close(code=4401, reason=str(error.detail))
        return

    if bundle_store.get(asserted.username, asserted.device_id) is None:
        await websocket.close(code=4404, reason="bundle_not_found")
        return

    await websocket.accept()
    await push_registry.register(asserted.username, asserted.device_id, websocket)
    try:
        while True:
            # We discard incoming frames; the connection exists purely
            # so the relay can push outbound `new_pending` notifications.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception as error:  # noqa: BLE001 — defensive
        log.debug(
            "ws session ended for %s:%s with %s",
            asserted.username,
            asserted.device_id,
            error,
        )
    finally:
        await push_registry.unregister(
            asserted.username, asserted.device_id, websocket
        )
