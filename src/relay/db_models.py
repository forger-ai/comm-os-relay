"""SQLModel tables for the relay's persistent state."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class StoredBundle(SQLModel, table=True):
    """One row per `(username, device_id)` registered with the relay.

    Multi-device clients publish a separate bundle for each device; the
    composite primary key keeps every device addressable independently.
    Legacy single-device clients use `device_id=1`.
    """

    username: str = Field(primary_key=True, index=True)
    device_id: int = Field(default=1, primary_key=True)
    display_name: str
    registration_id: int
    identity_public_key: str
    signing_public_key: str
    signed_prekey_key_id: int
    signed_prekey_public_key: str
    signed_prekey_signature: str
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class StoredOneTimePreKey(SQLModel, table=True):
    __table_args__ = (
        UniqueConstraint(
            "username",
            "device_id",
            "key_id",
            name="uq_otpk_username_device_key_id",
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True)
    device_id: int = Field(default=1, index=True)
    key_id: int
    public_key: str
    consumed: bool = Field(default=False, index=True)
    created_at: datetime = Field(default_factory=_utcnow)


class StoredPendingMessage(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    to_username: str = Field(index=True)
    to_device_id: int = Field(default=1, index=True)
    from_username: str
    from_device_id: int = Field(default=1)
    received_at: datetime = Field(default_factory=_utcnow)
    envelope_json: str


class ReplayNonce(SQLModel, table=True):
    nonce: str = Field(primary_key=True)
    seen_at: datetime = Field(default_factory=_utcnow, index=True)


class StoredBlob(SQLModel, table=True):
    """Metadata for opaque ciphertext blobs uploaded by clients.

    The actual bytes live on disk under `data/blobs/{id}` to avoid
    bloating the SQLite file with multi-megabyte payloads.
    """

    id: str = Field(primary_key=True)
    owner_username: str = Field(index=True)
    size: int
    created_at: datetime = Field(default_factory=_utcnow, index=True)
    last_accessed_at: datetime = Field(default_factory=_utcnow, index=True)
