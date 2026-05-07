# comm-os-relay

Thin relay server for [CommOs](../workspace/apps/comm-os). Stores bundles and ciphertext for delivery between clients. Designed so the operator cannot read message content even with full server access.

## Status

Skeleton (v0.1.0). Bundle publication and lookup are implemented in memory; message queuing is stubbed and returns `501`.

## What this server does

- Holds a registry of `username -> bundle` so a client can find another user's keys.
- Consumes one one-time pre-key per `GET /bundle/{username}` and returns it alongside the rest of the bundle.
- Returns `404` when a username is unknown.
- Reports remaining one-time pre-keys per username for client refill decisions.

## What this server does not do (yet)

- Authenticate registrants (no signature verification on `/register`).
- Persist anything (in-memory store only).
- Queue or deliver messages.
- Push events to listeners over WebSocket.
- Rate-limit or quota anything.

These are the next pieces in the Fase 1 plan.

## API

| Method | Path | Status |
|---|---|---|
| `GET` | `/health` | OK |
| `POST` | `/register` | OK |
| `GET` | `/bundle/{username}` | OK (consumes one OPK) |
| `GET` | `/bundle/{username}/stats` | OK |
| `POST` | `/messages` | 501 stub |
| `GET` | `/messages/pending/{username}` | 501 stub |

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
