# comm-os-relay

Thin relay server for [CommOs](../workspace/apps/comm-os). Stores bundles and ciphertext for delivery between clients. Designed so the operator cannot read message content even with full server access.

## Status

Persistent v0.8.0. Bundle publication, lookup, message queueing, replay protection, opaque ciphertext blobs, and a real-time push channel all live in the relay. Persistent state (bundles, OPK pools, pending queue, replay nonces, blob metadata) is in `data/relay.sqlite`; blob payloads spill to `data/blobs/{blob_id}` on disk. Mutating endpoints are signed. Bundle reads are rate-limited per IP. Multi-device addressing: bundles are keyed on `(username, device_id)`, signed requests carry `X-CommOs-Device-Id`, every device under a single username must share the same Ed25519 signing key, and `GET /bundles/{username}` enumerates every registered device for fan-out callers. v0.8.0 adds a `WS /ws` push channel: a device opens a long-lived signed WebSocket and the relay pushes `{"type":"new_pending"}` whenever a new envelope is enqueued for that exact `(username, device_id)`, replacing the polling latency floor. Backed by a 43-case pytest suite covering auth, rebinding, OPK consumption, FIFO drain, rate limiting, replay protection, blob upload + download, per-device addressing, cross-device signing-key gate, and the WebSocket push channel (handshake auth, per-device routing, disconnect cleanup).

## What this server does

- Holds a registry of `username -> bundle` so a client can find another user's keys.
- Consumes one one-time pre-key per `GET /bundle/{username}` and returns it alongside the rest of the bundle.
- Queues opaque envelopes per recipient and drains them on pickup; surviving messages outlive process restarts.
- Reports remaining one-time pre-keys and pending message count per username.
- Authenticates `POST /register`, `POST /messages`, and `GET /messages/pending/{username}` with Ed25519 signatures bound to the registered username (see Authentication below).
- Persists replay nonces with a sliding window (10 min) so replay protection survives restarts too.

## Storage

The relay uses SQLite by default (`data/relay.sqlite`). Override with `RELAY_DATABASE_URL` to point to a different file or a different SQLAlchemy backend. Tables are auto-created on startup. WAL is enabled.

## What this server does not do (yet)

- Push events to listeners over WebSocket (clients poll `/messages/pending/{username}`).
- Rotate or revoke a registered signing key.
- Garbage-collect long-consumed one-time pre-keys.
- Rate-limit anything other than bundle reads (signed `/messages` and `/messages/pending` are not rate-limited yet).
- Persist the rate-limit buckets across restarts (in-process state, resets on relaunch).

## Authentication

Each protected request carries four headers:

| Header | Value |
|---|---|
| `X-CommOs-Username` | The asserting username. |
| `X-CommOs-Signature` | Hex-encoded Ed25519 signature over the canonical input. |
| `X-CommOs-Timestamp` | Unix seconds. Must be within ±5 minutes of server time. |
| `X-CommOs-Nonce` | Random hex. Rejected if seen within the last 10 minutes. |

The canonical signing input is

```
{method}\n{path}\n{timestamp}\n{nonce}\n{sha256_hex(body)}
```

For `POST /register` the signature is verified against the `signing_public_key` embedded in the bundle (proof of key possession). The relay then binds the username to that key. Subsequent `POST /register` calls for the same username must use the same key, otherwise the relay returns `409 username_already_bound_to_different_key`.

For `POST /messages` the asserting username must equal the `from_username` field. For `GET /messages/pending/{username}` the asserting username must equal the path. Mismatches return `403`.

`GET /bundle/{username}` and `GET /bundle/{username}/stats` are unauthenticated reads — anyone can look up a registered user's bundle. This is the same trade-off Signal makes; rate limiting is the practical mitigation against drain attacks.

## API

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/health` | no | |
| `POST` | `/register` | yes (key from body, then bound) | Idempotent for the same key. |
| `GET` | `/bundle/{username}` | no | Consumes one OPK per call. |
| `GET` | `/bundle/{username}/stats` | no | Reports remaining OPKs and pending messages. |
| `POST` | `/messages` | yes (must match `from_username`) | Queues an opaque envelope. |
| `GET` | `/messages/pending/{username}` | yes (must match path) | Drains the queue. |
| `POST` | `/blob` | yes | Uploads an opaque ciphertext (max 50 MB) and returns a blob id. |
| `GET` | `/blob/{blob_id}` | yes | Returns the ciphertext bytes for the blob id. |

The wire format for `RegisterBundle` matches the response shape of CommOs's `GET /api/identity/bundle`. A client publishes what it already computed without reshaping.

## Local Development

```bash
uv sync
uv run fastapi dev src/relay/main.py
```

The relay listens on `http://127.0.0.1:8000` by default.

## Operational Promise

The relay only sees opaque bytes:

- Bundles contain public keys and signatures; the relay never receives private keys.
- Messages (when queued) carry ciphertext only, with metadata limited to recipient and timestamps.

Anyone running the relay can disrupt delivery but cannot read content. This is the same threat model as Signal's server.

## License

MIT.
