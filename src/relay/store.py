"""Persistent storage for the relay.

Backed by SQLite via SQLModel. The class APIs are the same as the previous
in-memory skeleton; the implementations now survive process restarts.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, delete, select

from pathlib import Path
import secrets

from relay.db import engine
from relay.db_models import (
    ReplayNonce,
    StoredBlob,
    StoredBundle,
    StoredOneTimePreKey,
    StoredPendingMessage,
)
from relay.wire import (
    DEFAULT_DEVICE_ID,
    PendingMessage,
    PreKeyPublic,
    QueueMessage,
    RegisterBundle,
    SignedPreKeyPublic,
)


@dataclass
class StoredBundleView:
    bundle: RegisterBundle


def _serialize_bundle(stored: StoredBundle) -> RegisterBundle:
    return RegisterBundle(
        username=stored.username,
        device_id=stored.device_id,
        display_name=stored.display_name,
        registration_id=stored.registration_id,
        identity_public_key=stored.identity_public_key,
        signing_public_key=stored.signing_public_key,
        signed_prekey=SignedPreKeyPublic(
            key_id=stored.signed_prekey_key_id,
            public_key=stored.signed_prekey_public_key,
            signature=stored.signed_prekey_signature,
        ),
        one_time_prekeys=[],
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BundleStore:
    """Bundles + unconsumed one-time pre-keys, persisted in SQLite.

    All public methods are keyed by `(username, device_id)`; callers that
    do not care about device addressing pass `device_id=DEFAULT_DEVICE_ID`.
    """

    def upsert(self, bundle: RegisterBundle) -> None:
        with Session(engine) as session:
            existing = session.exec(
                select(StoredBundle)
                .where(StoredBundle.username == bundle.username)
                .where(StoredBundle.device_id == bundle.device_id)
            ).first()
            now = _utcnow()
            if existing is None:
                session.add(
                    StoredBundle(
                        username=bundle.username,
                        device_id=bundle.device_id,
                        display_name=bundle.display_name,
                        registration_id=bundle.registration_id,
                        identity_public_key=bundle.identity_public_key,
                        signing_public_key=bundle.signing_public_key,
                        signed_prekey_key_id=bundle.signed_prekey.key_id,
                        signed_prekey_public_key=bundle.signed_prekey.public_key,
                        signed_prekey_signature=bundle.signed_prekey.signature,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                existing.display_name = bundle.display_name
                existing.registration_id = bundle.registration_id
                existing.identity_public_key = bundle.identity_public_key
                existing.signing_public_key = bundle.signing_public_key
                existing.signed_prekey_key_id = bundle.signed_prekey.key_id
                existing.signed_prekey_public_key = bundle.signed_prekey.public_key
                existing.signed_prekey_signature = bundle.signed_prekey.signature
                existing.updated_at = now
                session.add(existing)

            for opk in bundle.one_time_prekeys:
                try:
                    session.add(
                        StoredOneTimePreKey(
                            username=bundle.username,
                            device_id=bundle.device_id,
                            key_id=opk.key_id,
                            public_key=opk.public_key,
                        )
                    )
                    session.commit()
                except IntegrityError:
                    session.rollback()
                    # Same (username, device_id, key_id) was already
                    # accepted earlier; idempotent on bundle refresh.
            session.commit()

    def get(
        self,
        username: str,
        device_id: int = DEFAULT_DEVICE_ID,
    ) -> Optional[StoredBundleView]:
        with Session(engine) as session:
            row = session.exec(
                select(StoredBundle)
                .where(StoredBundle.username == username)
                .where(StoredBundle.device_id == device_id)
            ).first()
            if row is None:
                return None
            return StoredBundleView(bundle=_serialize_bundle(row))

    def list_devices(self, username: str) -> list[StoredBundleView]:
        with Session(engine) as session:
            rows = session.exec(
                select(StoredBundle)
                .where(StoredBundle.username == username)
                .order_by(StoredBundle.device_id.asc())  # type: ignore[union-attr]
            ).all()
            return [StoredBundleView(bundle=_serialize_bundle(r)) for r in rows]

    def has_any_device(self, username: str) -> bool:
        with Session(engine) as session:
            row = session.exec(
                select(StoredBundle.device_id)
                .where(StoredBundle.username == username)
                .limit(1)
            ).first()
            return row is not None

    def consume_one_time_prekey(
        self,
        username: str,
        device_id: int = DEFAULT_DEVICE_ID,
    ) -> Optional[PreKeyPublic]:
        with Session(engine) as session:
            row = session.exec(
                select(StoredOneTimePreKey)
                .where(StoredOneTimePreKey.username == username)
                .where(StoredOneTimePreKey.device_id == device_id)
                .where(StoredOneTimePreKey.consumed.is_(False))  # type: ignore[union-attr]
                .order_by(StoredOneTimePreKey.id.asc())
                .limit(1)
            ).first()
            if row is None:
                return None
            row.consumed = True
            session.add(row)
            session.commit()
            return PreKeyPublic(key_id=row.key_id, public_key=row.public_key)

    def remaining_one_time_prekeys(
        self,
        username: str,
        device_id: int = DEFAULT_DEVICE_ID,
    ) -> int:
        with Session(engine) as session:
            rows = session.exec(
                select(StoredOneTimePreKey)
                .where(StoredOneTimePreKey.username == username)
                .where(StoredOneTimePreKey.device_id == device_id)
                .where(StoredOneTimePreKey.consumed.is_(False))  # type: ignore[union-attr]
            ).all()
            return len(rows)


class MessageQueue:
    """Per-device FIFO queue of opaque envelopes, persisted in SQLite."""

    def enqueue(self, message: QueueMessage) -> None:
        with Session(engine) as session:
            session.add(
                StoredPendingMessage(
                    to_username=message.to_username,
                    to_device_id=message.to_device_id,
                    from_username=message.from_username,
                    from_device_id=message.from_device_id,
                    envelope_json=json.dumps(message.envelope),
                )
            )
            session.commit()

    def drain(
        self,
        username: str,
        device_id: int = DEFAULT_DEVICE_ID,
    ) -> list[PendingMessage]:
        with Session(engine) as session:
            rows = session.exec(
                select(StoredPendingMessage)
                .where(StoredPendingMessage.to_username == username)
                .where(StoredPendingMessage.to_device_id == device_id)
                .order_by(StoredPendingMessage.id.asc())
            ).all()
            captured = [
                PendingMessage(
                    from_username=r.from_username,
                    from_device_id=r.from_device_id,
                    received_at=r.received_at,
                    envelope=json.loads(r.envelope_json),
                )
                for r in rows
            ]
            for r in rows:
                session.delete(r)
            session.commit()
            return captured

    def pending_count(
        self,
        username: str,
        device_id: int = DEFAULT_DEVICE_ID,
    ) -> int:
        with Session(engine) as session:
            rows = session.exec(
                select(StoredPendingMessage)
                .where(StoredPendingMessage.to_username == username)
                .where(StoredPendingMessage.to_device_id == device_id)
            ).all()
            return len(rows)


class ReplayCache:
    """SQLite-backed nonce cache with sliding eviction."""

    def __init__(self, window_seconds: int) -> None:
        self._window_seconds = window_seconds

    def remember(self, nonce: str, timestamp: float) -> bool:
        cutoff = _utcnow() - timedelta(seconds=self._window_seconds)
        seen_at = datetime.fromtimestamp(time.time(), tz=timezone.utc)
        with Session(engine) as session:
            session.exec(delete(ReplayNonce).where(ReplayNonce.seen_at < cutoff))
            session.commit()
            try:
                session.add(ReplayNonce(nonce=nonce, seen_at=seen_at))
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False


@dataclass
class StoredBlobView:
    blob: StoredBlob
    payload: bytes


class BlobStore:
    """Filesystem + DB store for opaque ciphertext blobs."""

    def __init__(self, blobs_dir: Path) -> None:
        self._dir = blobs_dir
        self._dir.mkdir(parents=True, exist_ok=True)

    def put(self, owner_username: str, payload: bytes) -> StoredBlob:
        blob_id = secrets.token_hex(16)
        path = self._dir / blob_id
        path.write_bytes(payload)
        record = StoredBlob(
            id=blob_id,
            owner_username=owner_username,
            size=len(payload),
        )
        with Session(engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
        return record

    def get(self, blob_id: str) -> Optional[StoredBlobView]:
        with Session(engine) as session:
            row = session.get(StoredBlob, blob_id)
            if row is None:
                return None
            row.last_accessed_at = _utcnow()
            session.add(row)
            session.commit()
            session.refresh(row)
            path = self._dir / blob_id
            if not path.exists():
                return None
            return StoredBlobView(blob=row, payload=path.read_bytes())
