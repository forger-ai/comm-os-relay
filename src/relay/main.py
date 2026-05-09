from __future__ import annotations

import json
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status

from relay.auth import REPLAY_WINDOW_SECONDS, verify_request
from relay.db import _DEFAULT_DB_PATH, init_db
from relay.rate_limit import rate_limit_bundle_read
from relay.store import BlobStore, BundleStore, MessageQueue, ReplayCache
from relay.wire import (
    MAX_BLOB_BYTES,
    MAX_ENVELOPE_BYTES,
    BlobUploadResponse,
    FetchedBundle,
    PendingMessagesResponse,
    QueueMessage,
    RegisterBundle,
)

app = FastAPI(
    title="CommOs Relay",
    version="0.6.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

bundle_store = BundleStore()
message_queue = MessageQueue()
replay_cache = ReplayCache(window_seconds=REPLAY_WINDOW_SECONDS)
blob_store = BlobStore(_DEFAULT_DB_PATH.parent / "blobs")


@app.on_event("startup")
def _on_startup() -> None:
    init_db()


async def _resolve_signing_pubkey(username: str) -> bytes | None:
    stored = bundle_store.get(username)
    if stored is None:
        return None
    return bytes.fromhex(stored.bundle.signing_public_key)


async def authenticate(request: Request) -> str:
    return await verify_request(
        request,
        replay_cache=replay_cache,
        resolve_signing_pubkey=_resolve_signing_pubkey,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/register", status_code=status.HTTP_204_NO_CONTENT)
async def register(bundle: RegisterBundle, request: Request) -> None:
    expected_pubkey = bytes.fromhex(bundle.signing_public_key)
    asserted_username = await verify_request(
        request,
        replay_cache=replay_cache,
        resolve_signing_pubkey=_resolve_signing_pubkey,
        expected_signing_pubkey=expected_pubkey,
    )
    if asserted_username != bundle.username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="username_mismatch",
        )

    existing = bundle_store.get(bundle.username)
    if existing is not None and existing.bundle.signing_public_key != bundle.signing_public_key:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="username_already_bound_to_different_key",
        )

    bundle_store.upsert(bundle)


@app.get(
    "/bundle/{username}",
    response_model=FetchedBundle,
    dependencies=[Depends(rate_limit_bundle_read)],
)
def fetch_bundle(username: str) -> FetchedBundle:
    stored = bundle_store.get(username)
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )

    one_time = bundle_store.consume_one_time_prekey(username)

    return FetchedBundle(
        username=stored.bundle.username,
        display_name=stored.bundle.display_name,
        registration_id=stored.bundle.registration_id,
        identity_public_key=stored.bundle.identity_public_key,
        signing_public_key=stored.bundle.signing_public_key,
        signed_prekey=stored.bundle.signed_prekey,
        one_time_prekey=one_time,
    )


@app.get(
    "/bundle/{username}/stats",
    dependencies=[Depends(rate_limit_bundle_read)],
)
def bundle_stats(username: str) -> dict[str, int]:
    if bundle_store.get(username) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )
    return {
        "remaining_one_time_prekeys": bundle_store.remaining_one_time_prekeys(
            username
        ),
        "pending_messages": message_queue.pending_count(username),
    }


@app.post("/messages", status_code=status.HTTP_204_NO_CONTENT)
async def queue_message(
    message: QueueMessage,
    asserted_username: str = Depends(authenticate),
) -> None:
    if asserted_username != message.from_username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_username_mismatch",
        )
    if bundle_store.get(message.to_username) is None:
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


@app.get("/messages/pending/{username}", response_model=PendingMessagesResponse)
async def fetch_pending(
    username: str,
    asserted_username: str = Depends(authenticate),
) -> PendingMessagesResponse:
    if asserted_username != username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="cannot_pickup_for_others",
        )
    if bundle_store.get(username) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="bundle_not_found",
        )
    return PendingMessagesResponse(messages=message_queue.drain(username))


# ── Encrypted blob storage ──────────────────────────────────────────────────


@app.post(
    "/blob",
    response_model=BlobUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_blob(
    request: Request,
    asserted_username: str = Depends(authenticate),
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
    record = blob_store.put(asserted_username, payload)
    return BlobUploadResponse(blob_id=record.id, size=record.size)


@app.get("/blob/{blob_id}")
async def download_blob(
    blob_id: str,
    asserted_username: str = Depends(authenticate),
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
