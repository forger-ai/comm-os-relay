"""Shared fixtures for the comm-os-relay test suite."""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

import pytest

# Critical: configure the relay's DB path before any app.* imports.
_TEST_DB = Path(tempfile.gettempdir()) / "comm_os_relay_pytest.sqlite"
if _TEST_DB.exists():
    _TEST_DB.unlink()
os.environ["RELAY_DATABASE_URL"] = f"sqlite:///{_TEST_DB}"

from fastapi.testclient import TestClient  # noqa: E402
from nacl.public import PrivateKey  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402

from relay.db import engine, init_db  # noqa: E402
from relay.main import app  # noqa: E402
from relay.rate_limit import _BUNDLE_READ_BUCKET  # noqa: E402


@dataclass
class SignerKeys:
    """Local-only key material a test uses to sign relay requests."""

    signing: SigningKey
    identity_priv: PrivateKey
    spk_priv: PrivateKey
    opk_priv: PrivateKey

    @property
    def signing_public_hex(self) -> str:
        return bytes(self.signing.verify_key).hex()

    @property
    def identity_public_hex(self) -> str:
        return bytes(self.identity_priv.public_key).hex()


@pytest.fixture(autouse=True)
def _reset_state() -> Iterator[None]:
    SQLModel.metadata.drop_all(engine)
    init_db()
    with _BUNDLE_READ_BUCKET._lock:
        _BUNDLE_READ_BUCKET._buckets.clear()
    yield
    SQLModel.metadata.drop_all(engine)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(app) as c:
        yield c


def make_signer_keys() -> SignerKeys:
    return SignerKeys(
        signing=SigningKey.generate(),
        identity_priv=PrivateKey.generate(),
        spk_priv=PrivateKey.generate(),
        opk_priv=PrivateKey.generate(),
    )


def make_sibling_device(primary: SignerKeys) -> SignerKeys:
    """Mint a sibling-device bundle for the same identity.

    Multi-device CommOs shares the BIP39 seed across machines, so the
    Ed25519 signing key — derived from the seed — is identical on every
    device. Other key material (identity X25519, signed pre-key, OPK)
    is generated fresh per device (random; not derived).
    """
    return SignerKeys(
        signing=primary.signing,
        identity_priv=PrivateKey.generate(),
        spk_priv=PrivateKey.generate(),
        opk_priv=PrivateKey.generate(),
    )


def build_bundle_payload(
    username: str,
    keys: SignerKeys,
    *,
    device_id: int = 1,
    display_name: Optional[str] = None,
    registration_id: int = 1,
    one_time_prekeys: Optional[list[tuple[int, bytes]]] = None,
) -> dict[str, Any]:
    spk_pub = bytes(keys.spk_priv.public_key)
    spk_sig = keys.signing.sign(spk_pub).signature
    if one_time_prekeys is None:
        one_time_prekeys = [(1, bytes(keys.opk_priv.public_key))]

    return {
        "username": username,
        "device_id": device_id,
        "display_name": display_name or f"{username} display",
        "registration_id": registration_id,
        "identity_public_key": keys.identity_public_hex,
        "signing_public_key": keys.signing_public_hex,
        "signed_prekey": {
            "key_id": 1,
            "public_key": spk_pub.hex(),
            "signature": spk_sig.hex(),
        },
        "one_time_prekeys": [
            {"key_id": kid, "public_key": pub.hex()}
            for kid, pub in one_time_prekeys
        ],
    }


def sign_headers(
    *,
    method: str,
    path: str,
    body: bytes,
    signing_key: SigningKey,
    username: str,
    device_id: int = 1,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> dict[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    nonce_hex = nonce if nonce is not None else secrets.token_hex(16)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = (
        f"{method}\n{path}\n{ts}\n{nonce_hex}\n{body_hash}".encode("ascii")
    )
    sig = signing_key.sign(canonical).signature.hex()
    return {
        "X-CommOs-Username": username,
        "X-CommOs-Device-Id": str(device_id),
        "X-CommOs-Signature": sig,
        "X-CommOs-Timestamp": ts,
        "X-CommOs-Nonce": nonce_hex,
    }


def register(
    client: TestClient,
    keys: SignerKeys,
    username: str = "alice_t",
    *,
    device_id: int = 1,
    one_time_prekeys: Optional[list[tuple[int, bytes]]] = None,
) -> dict[str, Any]:
    payload = build_bundle_payload(
        username,
        keys,
        device_id=device_id,
        one_time_prekeys=one_time_prekeys,
    )
    body = _json_bytes(payload)
    headers = sign_headers(
        method="POST",
        path="/register",
        body=body,
        signing_key=keys.signing,
        username=username,
        device_id=device_id,
    )
    headers["Content-Type"] = "application/json"
    response = client.post("/register", content=body, headers=headers)
    response.raise_for_status()
    return payload


def _json_bytes(payload: dict[str, Any]) -> bytes:
    import json

    return json.dumps(payload).encode("utf-8")
