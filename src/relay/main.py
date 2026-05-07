from __future__ import annotations

from fastapi import FastAPI, HTTPException, status

from relay.store import BundleStore
from relay.wire import FetchedBundle, RegisterBundle

app = FastAPI(
    title="CommOs Relay",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

bundle_store = BundleStore()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/register", status_code=status.HTTP_204_NO_CONTENT)
def register(bundle: RegisterBundle) -> None:
    bundle_store.upsert(bundle)


@app.get("/bundle/{username}", response_model=FetchedBundle)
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


@app.get("/bundle/{username}/stats")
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
    }


@app.post("/messages", status_code=status.HTTP_501_NOT_IMPLEMENTED)
def queue_message() -> None:
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="messages_pending_implementation",
    )


@app.get("/messages/pending/{username}", status_code=status.HTTP_501_NOT_IMPLEMENTED)
def fetch_pending(username: str) -> None:
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="messages_pending_implementation",
    )
