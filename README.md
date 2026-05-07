# comm-os-relay

Thin relay server for [CommOs](../workspace/apps/comm-os). Stores bundles and ciphertext for delivery between clients. Designed so the operator cannot read message content even with full server access.

## Status

In-memory v0.3.0. Bundle publication, lookup, and message queueing are implemented in memory. Mutating endpoints are signed; persistence and rate limiting are still pending.

## What this server does

- Holds a registry of `username -> bundle` so a client can find another user's keys.
- Consumes one one-time pre-key per `GET /bundle/{username}` and returns it alongside the rest of the bundle.
- Queues opaque envelopes per recipient and drains them on pickup.
- Reports remaining one-time pre-keys and pending message count per username.
- Authenticates `POST /register`, `POST /messages`, and `GET /messages/pending/{username}` with Ed25519 signatures bound to the registered username (see Authentication below).

## What this server does not do (yet)

- Persist anything (in-memory store only — restarting loses state).
- Push events to listeners over WebSocket (clients poll `/messages/pending/{username}`).
- Rate-limit or quota anything (e.g., bundle reads can be abused to drain OPKs).
- Rotate or revoke a registered signing key.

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
