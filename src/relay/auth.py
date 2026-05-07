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
"""

from __future__ import annotations

import hashlib
import time
from threading import Lock
from typing import Awaitable, Callable, Optional

from fastapi import HTTPException, Request, status
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

CLOCK_SKEW_SECONDS = 300
REPLAY_WINDOW_SECONDS = 600

HEADER_USERNAME = "X-CommOs-Username"
HEADER_SIGNATURE = "X-CommOs-Signature"
HEADER_TIMESTAMP = "X-CommOs-Timestamp"
HEADER_NONCE = "X-CommOs-Nonce"


class ReplayCache:
    """Tracks nonces seen within the replay window."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = Lock()

    def remember(self, nonce: str, timestamp: float) -> bool:
        with self._lock:
            now = time.time()
            self._seen = {
                n: t
                for n, t in self._seen.items()
                if t > now - REPLAY_WINDOW_SECONDS
            }
            if nonce in self._seen:
                return False
            self._seen[nonce] = timestamp
            return True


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


def _read_headers(request: Request) -> tuple[str, str, str, str]:
    headers = request.headers
    username = headers.get(HEADER_USERNAME) or headers.get(HEADER_USERNAME.lower())
    signature = headers.get(HEADER_SIGNATURE) or headers.get(HEADER_SIGNATURE.lower())
    timestamp = headers.get(HEADER_TIMESTAMP) or headers.get(HEADER_TIMESTAMP.lower())
    nonce = headers.get(HEADER_NONCE) or headers.get(HEADER_NONCE.lower())
    if not username or not signature or not timestamp or not nonce:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing_auth_headers",
        )
    return username, signature, timestamp, nonce


async def verify_request(
    request: Request,
    *,
    replay_cache: ReplayCache,
    resolve_signing_pubkey: Callable[[str], Awaitable[Optional[bytes]]],
    expected_signing_pubkey: Optional[bytes] = None,
) -> str:
    """Verify the signature on `request` and return the asserting username."""
    username, signature_hex, timestamp_str, nonce = _read_headers(request)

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
        signing_pubkey = await resolve_signing_pubkey(username)
        if signing_pubkey is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="unknown_username",
            )

    body_bytes = await request.body()
    canonical = _canonical_signing_input(
        method=request.method,
        path=request.url.path,
        timestamp=timestamp_str,
        nonce=nonce,
        body=body_bytes,
    )

    try:
        VerifyKey(signing_pubkey).verify(canonical, signature)
    except (BadSignatureError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="signature_invalid",
        ) from error

    return username
