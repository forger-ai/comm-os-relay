# comm-os-relay

Thin relay server for [CommOs](../workspace/apps/comm-os). Stores bundles and ciphertext for delivery between clients. Designed so the operator cannot read message content even with full server access.

## Status

In-memory skeleton (v0.2.0). Bundle publication, lookup, and message queueing are implemented in memory. Persistence and request authentication are still pending.

## What this server does

- Holds a registry of `username -> bundle` so a client can find another user's keys.
- Consumes one one-time pre-key per `GET /bundle/{username}` and returns it alongside the rest of the bundle.
- Queues opaque envelopes per recipient and drains them on pickup.
- Reports remaining one-time pre-keys and pending message count per username.

## What this server does not do (yet)

- Authenticate registrants (no signature verification on `/register` or `/messages`).
- Persist anything (in-memory store only — restarting loses state).
- Push events to listeners over WebSocket (clients poll `/messages/pending/{username}`).
- Rate-limit or quota anything.

## API

| Method | Path | Status |
|---|---|---|
| `GET` | `/health` | OK |
| `POST` | `/register` | OK |
| `GET` | `/bundle/{username}` | OK (consumes one OPK) |
| `GET` | `/bundle/{username}/stats` | OK |
| `POST` | `/messages` | OK (queues opaque envelope for recipient) |
| `GET` | `/messages/pending/{username}` | OK (drains the queue) |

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
