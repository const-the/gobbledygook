# Cyber-SECS API — test FastAPI server

A runnable, in-memory test implementation of the supplied **Cyber-SECS API v0.1** OpenAPI 3.1 specification. It implements all eleven API paths, challenge-response registration and login, per-token logout, bearer-token authorization, seeded test accounts, group chats, opaque message storage, and basic rate limiting.

> **Testing only.** This is not a production-ready service: the data store is in memory, the seeded private keys are intentionally retrievable for testing by default, the crypto package is a pure-Python reference implementation, and several policies are assumptions where the spec is silent. Do not expose it to an untrusted network or reuse its test keys.

## Quick start

Python 3.10+ is recommended (developed/tested with Python 3.13).

```bash
cd cyber-secs-server
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python run.py
```

The service binds to `0.0.0.0:2137` (the spec's default port; binding to all interfaces also supports the Arena preview). Visit:

- `http://127.0.0.1:2137/health` — backend and server public key
- `http://127.0.0.1:2137/docs` — interactive API docs
- `http://127.0.0.1:2137/test/users` — test-only seed records including private keys

The service generates `server_keys.json` and `test_users.json` in its working directory on first startup. They are written with owner-only permissions and ignored by Git. **Keep these files private.** Since the store is in memory, users, tokens, group chats, and messages are reset at process restart; the generated server/user keys persist so seeded users can log in again.

Run the included client after starting the server:

```bash
python client_example.py
```

For a remote test server, set `BASE_URL` and point `SEED_FILE` at a copy of the test-user JSON obtained through the test-only endpoint:

```bash
BASE_URL=http://127.0.0.1:2137 SEED_FILE=test_users.json python client_example.py
```

Run the test suite:

```bash
python -m pytest -v
```

## Crypto and authentication

### Post-quantum signatures

The default signing backend is **ML-DSA-65 (FIPS 204)** using `dilithium-py`. Ed25519 is available as a classical fallback:

```bash
CRYPTO_BACKEND=ed25519 python run.py
```

The server and client must use the **same** backend. A backend change requires regenerating both `server_keys.json` and `test_users.json` (back up only if you know the key formats match). The test client imports the backend selected in the local environment. `dilithium-py` is a pure-Python reference implementation; it is suitable for this test service, not a production cryptographic deployment.

Registration uses `/auth/register/begin` and `/auth/register/confirm`: the client submits a UID, its public signing key, and a nonce; the server signs that nonce and issues its own challenge; the client proves possession by signing the raw decoded server challenge with the matching private key. The server only stores the account after proof verification. Registration does not replace an existing UID's public key. Challenges are one-shot and expire after 60 seconds by default. The spec says registration logs the client in, but its confirmation schema only permits an `html_response`; this server preserves that JSON shape and returns the newly issued bearer token in the `X-Session-Token` response header. The client can send that value as `Authorization: Bearer <token>`.

For existing users, the server signs the raw decoded client challenge bytes in `/auth/init`, and the client signs the raw decoded server challenge bytes in `/auth/login`. Session tokens expire after 24 hours. `POST /auth/logout` revokes only the presented session token (other sessions stay active). All random values use the OS-backed CSPRNG. `/health` publishes the server's public signing key for test convenience, but a real client must pin or otherwise authenticate that key out of band; fetching it from the same unauthenticated server does not by itself establish trust.

**Post-quantum limitation:** this server uses ML-DSA-65 for signatures, but the server does not implement a post-quantum KEM or message encryption. The example uses AES-256-GCM for client-side AEAD and only illustrative X25519 key wrapping (classical); replace it with ML-KEM or another vetted PQ KEM before making a post-quantum security claim. The API spec has no encryption-key publication endpoint, so key provisioning is left to clients/out-of-band setup.

### Seed accounts

On first startup the server creates `alice`, `bob`, `carol`, and `dave`; their `uid` values are `base64(SHA-256(username))`. It also creates two demonstration group chats and sample opaque messages. User private keys are stored only in `test_users.json` and are exposed by `GET /test/users` only to simplify testing. Other accounts can be created through the registration challenge-response flow. Because the store is in memory, accounts created through the API are lost on restart; seeded users persist via the test seed file.

To disable that private-key endpoint:

```bash
ALLOW_TEST_USERS_ENDPOINT=false python run.py
```

To start without creating missing demo users:

```bash
SEED_ON_STARTUP=false python run.py
```

The `uid`, group-chat ID, and message ID fields appear in URL paths. The server therefore emits **URL-safe Base64** (`-` and `_` instead of `+` and `/`) for IDs, while its decoder accepts both standard and URL-safe alphabets. This avoids a standard-Base64 `/` being interpreted as a path separator. Clients should use the exact IDs returned by the API and URL-encode path parameters when necessary.

## Implemented API paths

| Method | Path | Behavior |
|---|---|---|
| `POST` | `/auth/register/begin` | Start registration and issue a signed challenge |
| `POST` | `/auth/register/confirm` | Verify key ownership; create account and issue session token in `X-Session-Token` |
| `POST` | `/auth/init` | Sign client nonce; issue expiring login challenge |
| `POST` | `/auth/login` | Verify client signature; issue session bearer token |
| `POST` | `/auth/logout` | Revoke the bearer token used for the request |
| `GET` | `/user/{user_id}` | Return the user's public signing key |
| `GET` | `/user/{user_id}/gcs` | Return the authenticated user's group chats |
| `POST` | `/gc/new` | Create a group chat; caller is leader/member |
| `GET` | `/gc/{groupchat_id}` | Return group-chat metadata and wrapped message keys |
| `GET` | `/gc/{groupchat_id}/message` | Return messages, optionally after `last_seen_id` |
| `POST` | `/msg/send/{groupchat_id}` | Store an opaque AEAD ciphertext |

All endpoints except `/auth/register/begin`, `/auth/register/confirm`, `/auth/init`, and `/auth/login` require `Authorization: Bearer <token>`. Error bodies follow the spec shape `{ "html": "...", "response_reason": "..." }`; reasons are intentionally vague. FastAPI request-validation errors are returned as `400` rather than its default `422`.

### Assumptions/extensions where the spec is silent or inconsistent

- Invalid/missing bearer tokens return `401` by default (standard HTTP), but `AUTH_FAILURE_STATUS=403` can be used if a client accepts only statuses explicitly listed in the spec. The response body remains spec-shaped.
- `/auth/register/confirm` returns its bearer token in `X-Session-Token` as an extension, since the spec description says to log the account in while the declared success body has no token field.
- `/auth/logout` requires the body UID to match the authenticated UID and revokes only the current bearer token; a mismatched UID returns `400` because that is the only error status listed for the endpoint.
- `GET /user/{user_id}/gcs` is restricted to the caller's own UID; another UID returns `403`.
- Only members can fetch group-chat contents or send messages. The `send_message` response list in the spec omits `403`; this implementation uses the generic spec-shaped error for a non-member.
- `/auth/login` returns `408` for an expired challenge and `403` for absent/invalid challenge data. The spec mentions timeout in both descriptions.
- The `418` response has no trigger in the spec; for testing it is opt-in with `X-Teapot: true` on `/auth/login`.
- Message IDs are generated if omitted (they are optional in the request schema), duplicate IDs within a group chat are rejected, and a `limit` query parameter (default 100, max 1000) is accepted for message pagination.
- `POST /gc/new` returns the creator's current group-chat list because that is the response schema specified for the endpoint.

## Configuration

All settings are environment variables (defaults shown):

| Variable | Default | Purpose |
|---|---:|---|
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `2137` | HTTP port |
| `CRYPTO_BACKEND` | `ml-dsa` | `ml-dsa` or `ed25519` |
| `CHALLENGE_TTL_SECONDS` | `60` | Auth challenge expiry |
| `TOKEN_TTL_SECONDS` | `86400` | Session token expiry |
| `RATE_LIMIT_PER_MINUTE` | `120` | Per-IP limit for protected API requests |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `30` | Per-IP auth request limit |
| `AUTH_FAILURE_STATUS` | `401` | Change to `403` for spec-only status codes |
| `SERVER_KEYS_FILE` | `server_keys.json` | Persisted server signing keys |
| `SEED_FILE` | `test_users.json` | Seed users/private keys |
| `SEED_ON_STARTUP` | `true` | Create demo accounts if seed file absent |
| `ALLOW_TEST_USERS_ENDPOINT` | `true` | Expose private-key seed JSON for tests; disable outside local testing |

## Production checklist

Before any real deployment: replace the in-memory store with a database; remove `/test/users`; provision users without storing/exposing their private keys; protect and rotate server key material; use audited PQ signature and KEM implementations with side-channel review; implement proper key publication/distribution and message-key rotation; use TLS; restrict CORS; use a shared rate limiter; validate all business rules; configure logging/monitoring; and have the protocol's cryptographic assumptions independently reviewed.
