"""Wire format shared between CommOs clients and the relay.

Field shapes match what the CommOs app's `GET /api/identity/bundle`
returns, so a client can publish what it computed without reshaping.

Hex strings are lowercase. Sizes are validated by the relay only as far as
preventing obvious abuse; cryptographic correctness is the client's job.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field

USERNAME_PATTERN = r"^[a-z0-9_]{3,32}$"
HEX32 = r"^[0-9a-f]{64}$"
HEX64 = r"^[0-9a-f]{128}$"
MAX_OPK_PER_BUNDLE = 1000
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_BLOB_BYTES = 50 * 1024 * 1024
DEFAULT_DEVICE_ID = 1
MIN_DEVICE_ID = 1
MAX_DEVICE_ID = 255


class SignedPreKeyPublic(BaseModel):
    key_id: int = Field(ge=0)
    public_key: str = Field(pattern=HEX32)
    signature: str = Field(pattern=HEX64)


class PreKeyPublic(BaseModel):
    key_id: int = Field(ge=0)
    public_key: str = Field(pattern=HEX32)


class RegisterBundle(BaseModel):
    username: str = Field(pattern=USERNAME_PATTERN)
    device_id: int = Field(default=DEFAULT_DEVICE_ID, ge=MIN_DEVICE_ID, le=MAX_DEVICE_ID)
    display_name: str = Field(min_length=1, max_length=64)
    registration_id: int = Field(ge=0)
    identity_public_key: str = Field(pattern=HEX32)
    signing_public_key: str = Field(pattern=HEX32)
    signed_prekey: SignedPreKeyPublic
    one_time_prekeys: list[PreKeyPublic] = Field(max_length=MAX_OPK_PER_BUNDLE)


class FetchedBundle(BaseModel):
    username: str
    device_id: int = DEFAULT_DEVICE_ID
    display_name: str
    registration_id: int
    identity_public_key: str
    signing_public_key: str
    signed_prekey: SignedPreKeyPublic
    one_time_prekey: Optional[PreKeyPublic] = None


class FetchedBundleList(BaseModel):
    """All registered devices for a username."""

    username: str
    bundles: list[FetchedBundle]


class QueueMessage(BaseModel):
    """Envelope shipped from sender to relay for delivery to recipient.

    The relay treats `envelope` as opaque: it only stores and forwards.
    `to_device_id` selects which of the recipient's devices receives this
    envelope; clients fan out one QueueMessage per peer device.
    """

    from_username: str = Field(pattern=USERNAME_PATTERN)
    from_device_id: int = Field(default=DEFAULT_DEVICE_ID, ge=MIN_DEVICE_ID, le=MAX_DEVICE_ID)
    to_username: str = Field(pattern=USERNAME_PATTERN)
    to_device_id: int = Field(default=DEFAULT_DEVICE_ID, ge=MIN_DEVICE_ID, le=MAX_DEVICE_ID)
    envelope: dict[str, Any]


class PendingMessage(BaseModel):
    from_username: str
    from_device_id: int = DEFAULT_DEVICE_ID
    received_at: datetime
    envelope: dict[str, Any]


class PendingMessagesResponse(BaseModel):
    messages: list[PendingMessage]


class BlobUploadResponse(BaseModel):
    blob_id: str
    size: int
