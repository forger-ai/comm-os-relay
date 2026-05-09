"""Request authentication for the comm-os relay.

Every protected request is signed by the sender's Ed25519 signing key.
The signed bytes cover method, path, timestamp, nonce, and a sha256 of
the body so a man-in-the-middle cannot reuse the signature against a
different request shape.

The verifier:
- enforces a 5-minute clock skew window;
- rejects nonces it has seen in the last 10 minutes (replay protection);
- looks up the sender's signing public key from the bundle store
  (or accepts an explicitly provided one for `/register`).

Multi-device addressing: every signed request carries
`X-CommOs-Device-Id` (default 1 for legacy single-device clients). The
signing key is per-device, so the verifier resolves the pubkey by
`(username, device_id)` rather than username alone.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional, Protocol

from fastapi import HTTPException, Request, status
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

CLOCK_SKEW_SECONDS = 300
REPLAY_WINDOW_SECONDS = 600

HEADER_USERNAME = "X-CommOs-Username"
HEADER_DEVICE_ID = "X-CommOs-Device-Id"
HEADER_SIGNATURE = "X-CommOs-Signature"
HEADER_TIMESTAMP = "X-CommOs-Timestamp"
HEADER_NONCE = "X-CommOs-Nonce"

DEFAULT_DEVICE_ID = 1


@dataclass
class AuthenticatedSender:
    """The (username, device_id) that signed a request."""

    username: str
    device_id: int


class ReplayCacheLike(Protocol):
    """Protocol for any backend that implements replay protection."""

    def remember(self, nonce: str, timestamp: float) -> bool: ...


def _canonical_signing_input(
    *,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return (
        f"{method}\n{path}\n{timestamp}\n{nonce}\n{body_hash}".encode("ascii")
    )


def _read_headers(request: Request) -> tuple[str, int, str, str, str]:
    headers = request.headers
    username = headers.get(HEADER_USERNAME) or headers.get(HEADER_USERNAME.lower())
    signature = headers.get(HEADER_SIGNATURE) or headers.get(HEADER_SIGNATURE.lower())
    timestamp = headers.get(HEADER_TIMESTAMP) or headers.get(HEADER_TIMESTAMP.lower())
    nonce = headers.get(HEADER_NONCE) or headers.get(HEADER_NONCE.lower())
    raw_device = (
        headers.get(HEADER_DEVICE_ID)
        or headers.get(HEADER_DEVICE_ID.lower())
        or str(DEFAULT_DEVICE_ID)
    )
    if not username or not signature or not timestamp or not nonce:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing_auth_headers",
        )
    try:
        device_id = int(raw_device)
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_device_id",
        ) from error
    if device_id < 1 or device_id > 255:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="device_id_out_of_range",
        )
    return username, device_id, signature, timestamp, nonce


async def verify_canonical(
    *,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    replay_cache: ReplayCacheLike,
    resolve_signing_pubkey: Callable[[str, int], Awaitable[Optional[bytes]]],
    expected_signing_pubkey: Optional[bytes] = None,
) -> AuthenticatedSender:
    """Backend-agnostic verifier shared by HTTP and WebSocket handshakes.

    Takes the canonical signing inputs (method, path, headers, body)
    explicitly so callers that don't have a `Request` (e.g. a Starlette
    `WebSocket` accept handler) can authenticate the same way as REST.
    """
    username = _header_lookup(headers, HEADER_USERNAME)
    signature_hex = _header_lookup(headers, HEADER_SIGNATURE)
    timestamp_str = _header_lookup(headers, HEADER_TIMESTAMP)
    nonce = _header_lookup(headers, HEADER_NONCE)
    raw_device = _header_lookup(headers, HEADER_DEVICE_ID) or str(
        DEFAULT_DEVICE_ID
    )
    if not username or not signature_hex or not timestamp_str or not nonce:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing_auth_headers",
        )
    try:
        device_id = int(raw_device)
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_device_id",
        ) from error
    if device_id < 1 or device_id > 255:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="device_id_out_of_range",
        )

    try:
        timestamp = int(timestamp_str)
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_timestamp",
        ) from error

    now = time.time()
    if abs(now - timestamp) > CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="timestamp_skew",
        )

    if not replay_cache.remember(nonce, timestamp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="replay_detected",
        )

    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_signature_encoding",
        ) from error

    if expected_signing_pubkey is not None:
        signing_pubkey = expected_signing_pubkey
    else:
        signing_pubkey = await resolve_signing_pubkey(username, device_id)
        if signing_pubkey is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="unknown_username_or_device",
            )

    canonical = _canonical_signing_input(
        method=method,
        path=path,
        timestamp=timestamp_str,
        nonce=nonce,
        body=body,
    )

    try:
        VerifyKey(signing_pubkey).verify(canonical, signature)
    except (BadSignatureError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="signature_invalid",
        ) from error

    return AuthenticatedSender(username=username, device_id=device_id)


def _header_lookup(headers: dict[str, str], name: str) -> Optional[str]:
    """Case-insensitive lookup against a plain str→str header dict."""
    if name in headers:
        return headers[name]
    lower = name.lower()
    if lower in headers:
        return headers[lower]
    for key, value in headers.items():
        if key.lower() == lower:
            return value
    return None


async def verify_request(
    request: Request,
    *,
    replay_cache: ReplayCacheLike,
    resolve_signing_pubkey: Callable[[str, int], Awaitable[Optional[bytes]]],
    expected_signing_pubkey: Optional[bytes] = None,
) -> AuthenticatedSender:
    """Verify the signature on `request` and return the asserting sender."""
    body_bytes = await request.body()
    return await verify_canonical(
        method=request.method,
        path=request.url.path,
        headers=dict(request.headers),
        body=body_bytes,
        replay_cache=replay_cache,
        resolve_signing_pubkey=resolve_signing_pubkey,
        expected_signing_pubkey=expected_signing_pubkey,
    )


