# November protocol v1

November stores one personal vault per server data directory. The Web client creates the vault, unlocks it with a password and pairs Android devices. Android receives the same master key through a QR code and keeps an encrypted local mirror. Both clients can publish changes. The Go server stores ciphertext and coordinates writes; it does not derive the vault keys, decrypt the log or resolve the folder tree.

This document describes the interoperable format, the HTTP API and the limits of the current clients. The [canonical test vectors](../web/spec-vectors.json) are public test data, **not** example secrets for a real vault. See [Checking an implementation](#checking-an-implementation) for byte-level verification.

## Trust boundary

- A normal client never sends the master password, unwrapped master key (MK), plaintext file contents, filenames, MIME types or folder tree to the API. Device labels **are plaintext**. Avoid sensitive labels.
- The server can observe the password envelope, device IDs and token hashes, event IDs, order, lengths and timing, blob IDs, sizes, upload state and access patterns. Chunk overhead is predictable, so encrypted sizes disclose file lengths. Anyone with the header can test password guesses offline.
- HTTP authorization and vault decryption are separate. A valid API credential permits destructive operations without the MK. All holders of the MK share the same log key; events are not signed per device. Authentication tags do not prove who wrote an event or guarantee log completeness, freshness or availability. There is no rollback protection against a server replaying an older valid history.
- The Web client trusts the code delivered by its origin. A compromised origin can replace that code. Use trusted clients and authenticated transport. Locking cancels work and clears or releases sensitive state where possible; it cannot guarantee erasure of every browser, runtime, OS or storage copy. Plaintext downloads and exports are outside the vault.

## Cryptographic format

### Conventions

All text entering cryptographic operations is UTF-8, with no terminating NUL. `||` means byte concatenation. Use standard RFC 4648 Base64 with padding where required, no line breaks and no URL-safe alphabet for `_b64` fields. Hex is lowercase, two digits per byte. Byte counts below refer to decoded bytes. Use cryptographically secure randomness for keys, salts, nonces and IDs.

Vault encryption uses AES-256-GCM with a fresh 12-byte nonce per encryption and a 16-byte authentication tag. Never reuse a nonce with a key. Authenticate before returning plaintext. A JSON box stores `nonce_b64` separately and `ciphertext_b64 = Base64(ciphertext || tag)`. Header and log boxes have **no additional authenticated data (AAD)**. Binary blob chunks use the AAD below.

### Password envelope

The Web client generates a random 32-byte MK once. The server stores the following JSON object as `vault.header` (angle brackets denote placeholders):

```json
{
  "version": 1,
  "kdf": {
    "alg": "argon2id", "m_kib": 65536, "t": 3, "p": 1,
    "salt_b64": "<16 random bytes, Base64>"
  },
  "wrap": {
    "alg": "aes-256-gcm",
    "nonce_b64": "<12 random bytes, Base64>",
    "ciphertext_b64": "<32 encrypted MK bytes followed by 16 tag bytes, Base64>"
  }
}
```

1. Encode the password exactly as entered, without trimming or Unicode normalization. The Web form requires a repeated password of at least 12 UTF-16 code units on creation or change; this is not a server rule. On creation or change, the Web form displays a non-blocking warning if the password differs from its Unicode NFC form, without altering the entered bytes.
2. Derive a 32-byte key-encryption key (KEK) with Argon2id v1.3, 65,536 KiB of memory, three iterations, one lane and the decoded salt. These parameters are fixed, not instructions to accept arbitrary work factors from a header.
3. Encrypt the raw MK under the KEK. To unlock, validate the envelope, derive the KEK and authenticate the box. A wrong password and a damaged envelope can both cause authentication failure.

Changing the password verifies the old password and rewraps **the same MK** under a new salt, KEK and nonce. It does not re-encrypt blobs, invalidate earlier copies of the header, revoke devices or rotate the MK. Android pairing does not use the password envelope. There is no server-side password recovery.

### Subkeys

Use RFC 5869 HKDF-SHA-256 (extract and expand), with the raw MK as input key material and 32 output bytes per key. The info strings are literal, case-sensitive bytes.

| Purpose | Salt | Info |
| --- | --- | --- |
| All log events | Empty byte string (equivalent here to 32 zero bytes) | `vault-v1-log` |
| One blob, including a thumbnail | 16 bytes decoded from its 32-character hex ID, **not** the hex text | `vault-v1-blob` |

### Blob layout and ranges

A blob ID is 16 random bytes encoded as 32 lowercase hex characters. Generate a separate ID for each file and thumbnail. Committed blobs have no extension or file-level header. Their bytes are consecutive independently authenticated records:

```text
P = 2,097,152                      # maximum plaintext bytes per chunk (2 MiB)
E = P + 28 = 2,097,180             # encrypted stride
S = plain_size                     # nonnegative byte count from FILE_CREATE
N = max(1, ceil(S / P))            # chunk count, at most 2^32
T = S + 28 * N                     # enc_size in bytes

record[i] = nonce[12] || ciphertext[len(plain[i])] || tag[16]
AAD[i]    = UTF8("chunk-v1") || raw_blob_id[16] || uint32_be(i) || byte(i == N-1 ? 1 : 0)
```

Indices are zero-based. The 29-byte AAD is reconstructed, not stored. Every nonfinal plaintext chunk has length `P`. A full last chunk still sets the final flag; do not add an empty terminator. An empty file has **one** final record, index 0, containing just the nonce and tag. Thumbnails are optional, separately encrypted single-chunk JPEG blobs (index 0, final flag 1). Clients fetch them whole; the event does not include a thumbnail length.

For a plaintext offset `x` with `0 <= x < S`, use `i = floor(x / P)` and skip `x % P` plaintext bytes within the decoded chunk. Calculate `start = i * E` and `end = min(T, (i + 1) * E) - 1`. Request `Range: bytes=start-end` with these inclusive offsets. Verify `206`, `Content-Range: bytes start-end/T`, the returned length and the tag before slicing. Repeat for each intersecting chunk. For example, a file of `P + 1` bytes has `T = 2,097,209`; its final plaintext byte requires `Range: bytes=2097180-2097208`.

The ID, index and final flag bind each record to its expected position. Readers also need the expected total length from authenticated metadata. A successful seek authenticates only the records read, not the entire file. The wire index is an unsigned 32-bit integer; the Web reader additionally requires safe JavaScript integer sizes, including `T`.

## Encrypted operation log

### Event format

Serialize one JSON object as UTF-8 and seal it under the log key. Do not encrypt a whole HTTP batch as one box. For example, the following is the **plaintext** of a file creation, not a POST body:

```json
{
  "event_id": "e0784025-d962-4a8f-ae43-cdecd715104a",
  "ts_ms": 1765820000000,
  "op": "FILE_CREATE",
  "payload": {
    "node_id": "c735e188-0181-42ca-a7ca-c9259f165fcc",
    "parent_id": "root",
    "name": "example.bin",
    "mime": "application/octet-stream",
    "plain_size": 2097153,
    "blob_id": "808182838485868788898a8b8c8d8e8f",
    "media_ts_ms": 1765810000000
  }
}
```

Use fresh lowercase UUIDv4 strings for event and node IDs. `root` is the implicit root folder, never a new node ID. `parent_id` is `root` or a folder ID. Times are integer Unix milliseconds; use integers in the JavaScript safe range. Clients set `ts_ms = max(current_time_ms, largest_seen_or_generated_ts_ms + 1)` with an initial clock of zero, refuse to emit new events if the logical clock reaches `2^53 - 1` (`MAX_SAFE_INTEGER`), and warn in the UI if history timestamps exceed local wall time by more than 24 hours. This logical clock differs from both the server sequence and server receipt time.

Every payload contains `node_id`. The other fields emitted or understood by v1 clients are:

| `op` | Additional payload fields | Meaning |
| --- | --- | --- |
| `FOLDER_CREATE` | `parent_id`, `name` | Create a folder. |
| `FILE_CREATE` | `parent_id`, `name`, `mime`, `plain_size`, `blob_id`; optional `thumb_blob_id`, `media_ts_ms` | Reference committed blobs. Clients supply a modification time or fallback timestamp; Android does not retain it in the merged item. |
| `NODE_UPDATE` | `name` and/or `parent_id` | Rename and/or move; omitted fields are unchanged. This does not replace file content. |
| `NODE_TRASH` | `trashed_at_ms` | Mark this node as trashed; readers fall back to `ts_ms` if absent. |
| `NODE_RESTORE` | None | Remove this node's trash marker. |
| `NODE_PURGE` | `blob_ids` (array of file and thumbnail IDs, empty for folders) | Remove this node from the tree and record cleanup work. |

The outer row repeats `event_id` in clear alongside `nonce_b64` and `ciphertext_b64`. On read, authenticate, decode strict UTF-8, parse JSON and compare the inner and outer IDs. Reject invalid envelopes, unknown operations, unsafe timestamps and missing/non-string node IDs. The server cannot validate inner fields or references. Clients do not implement a full schema validator; do not rely on identical handling of malformed payloads.

### Synchronization and deterministic replay

1. Begin with `since=0` or the last successfully accepted **GET** sequence. Request up to 500 rows in ascending `seq` order. Require strictly increasing, not necessarily consecutive, sequences. Validate the whole page before advancing the cursor to its last sequence. Stop at a short page. A bad row halts further sync fail-closed; clients report safe diagnostics (`seq`, valid `event_id` and failure category such as GCM authentication failure or invalid fields) without leaking plaintext.
2. Keep history keyed by `event_id`, including acknowledged local appends. On `POST /api/v1/events`, require HTTP `200` and a `seqs` array containing one distinct positive safe integer per submitted row. Never advance the pull cursor from POST acknowledgments: concurrent appends may be missing. The Web session keeps history in memory; Android journals encrypted pages locally and replays them on unlock.
   On Web unlock, `log.load()` pulls the log without calling `blobs/purge` so transient storage cleanup errors do not block vault opening; `clean()` runs separately afterward.
3. Sort the full history by increasing `(ts_ms, event_id)`, comparing the ASCII UUIDs lexicographically, not by locale or server sequence. First register creations at `root` with initial names and file metadata. The first valid creation for an ID wins; different IDs with identical names coexist. Registering all creations first lets a child refer to a parent with a later timestamp.
4. Replay in that same order. At the first creation for each node, apply its parent. At each update, apply only the supplied fields, even if the update sorts before the creation. A move is valid only if its complete ancestor chain consists of existing folders leading to `root` without reaching the moving node. Ignore an invalid move independently of a rename. Later accepted assignments win per field. Trash and restore set and clear a marker. Purge removes the node; later operations on absent nodes do nothing, including duplicate creations.
5. Reparent surviving nodes whose direct parent disappeared to `root`. A folder tombstone alone does not delete its descendants. This preserves concurrent additions not explicitly purged.

### Trash and permanent deletion

The normal view hides trashed nodes and their descendants. Trash lists explicitly marked nodes. Both clients flag items older than 30 days (`now - trashed_at_ms > 30 * 86400000`) for **user review**, not automatic deletion. There is no server retention job.

On confirmed purge, pull first, keep selected roots that are still trashed and walk their current subtrees children first. Append one `NODE_PURGE` per node in batches of up to 500. Web confirms the appended `NODE_PURGE` events via `GET /api/v1/events` before calling `POST /api/v1/blobs/purge` with up to 500 unreferenced IDs per batch (skipping invalid blob IDs with a warning). Android removes the corresponding local mirror copies and leaves physical server cleanup to Web. Later Web syncs can retry cleanup from history. Log writes and file deletion are not one atomic operation. The encrypted log retains previous events and metadata after purge; deletion is not secure erasure or removal from backups.

## HTTP API

The API prefix is `/api/v1`. Send JSON with `Content-Type: application/json` except for raw chunk uploads (missing or non-JSON media types fail with `415 Unsupported Media Type`). The Go JSON handlers expect one value, reject unknown struct fields and bound request sizes. Cross-origin browser mutations to `/api/` are rejected (`403`) via `http.NewCrossOriginProtection`. Common handler failures use `{"error":"<HTTP status text>"}`: `400` invalid input, `401` failed authentication, `403` insufficient privileges, `413` oversized body, `415` unsupported media type, `500` storage/internal failure. Routing and native range errors can use other response formats. Responses default to `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`.

### Access and health

Two probes bypass the Go authorization middleware. `GET /healthz` is a liveness check: `200` with plain text `ok` and a newline, without touching SQLite. `GET /api/v1/health` checks SQLite connectivity and returns `200 {"status":"ok"}` or `503`. Neither validates a token, a header, a key or all stored blobs. Other API routes and static Web assets pass through the same middleware:

- If `Authorization` is present, it takes precedence over Web credentials. Supply exactly one `Authorization: Bearer <device_token>`. The server compares SHA-256 of the **64 ASCII hex characters**, not the decoded bytes, with active device digests. Invalid or revoked credentials fail without fallback.
- Without `Authorization`, `AUTH_MODE=cloudflare` checks one `Cf-Access-Jwt-Assertion` using the configured team issuer (`CF_ACCESS_TEAM_DOMAIN`), audience (`CF_ACCESS_AUD`), required expiry and RS256 signature against the team's signing keys. If `AUTH_MODE` is unset, providing either Cloudflare setting selects this mode; a partial configuration fails startup. With neither setting, unset or `cloudflare` mode accepts Bearer only.
- `AUTH_MODE=trusted_proxy` checks for one nonblank, comma-free value of the dedicated identity header named by `AUTH_PROXY_HEADER`. The app does not authenticate the proxy itself. Restrict origin access to a trusted proxy that strips caller-supplied values and sets its own after authentication. Without a configured header, only Bearer works.
- Explicit `AUTH_MODE=none` allows anonymous Web administration. Isolate it from untrusted networks. `none` and `trusted_proxy` default to `127.0.0.1:8480`; other modes default to `0.0.0.0:8480`. `VAULT_LISTEN_ADDR` overrides the IPv4 HTTP listener address.
- An active paired device may read the header, read and append events, and upload or read blobs. `PUT /api/v1/header`, `POST /api/v1/blobs/purge`, `GET /api/v1/devices` and `POST /api/v1/devices` are **Web-only** (`403` for Bearer credentials). Unactivated pending invitations are further restricted to `GET /api/v1/devices/me`, `GET /api/v1/events?since=0&limit=1`, `POST /api/v1/devices/activate` and `DELETE /api/v1/devices/{self}` (`403` for other API routes). The protocol provides no per-folder permissions or per-user vault separation.

### Header and events

| Method and path | Request and success | Constraints and conflicts |
| --- | --- | --- |
| `GET /api/v1/header` | `200` with the password envelope and `ETag` | Absent on an empty catalog: `404` with `ETag: "0"`. Absent while `events`, `blobs` or `devices` already have rows: `409` with no `ETag`. Do not initialize on a generic 404 or `409`. |
| `PUT /api/v1/header` | Envelope, at most 8,192 bytes; `204` with new `ETag` | Web-only (`403` for Bearer). Send exactly one `If-Match` equal to the current quoted tag, including `"0"` on first write. Missing or stale precondition: `412`. Occupied catalog without header: `409`. |
| `GET /api/v1/events?since=0&limit=500` | `200 {"events":[...]}`; empty page: `{"events":[]}` | Defaults shown. `since` is nonnegative and exclusive; `limit` is 1–500. Pending invites may only request `since=0&limit=1`. Each row adds `seq`, `device_id` (`web` or device ID) and `created_at` in server Unix milliseconds to the encrypted event. |
| `POST /api/v1/events` | `{"events":[{"event_id":"<uuid-v4>","nonce_b64":"...","ciphertext_b64":"..."}]}` → `200 {"seqs":[...]}` in input order | 1–500 rows, at most 8 MiB total JSON (array decoder halts above 500 items). Each nonce is 12 bytes; ciphertext **including tag** is 16–65,536 bytes. Lowercase UUIDv4 required. |

The header tag is quoted lowercase SHA-256 hex over the actual stored JSON bytes. The server validates stored header JSON before serving it (`500` if corrupt), refuses to start if `vault.db` is missing or empty alongside existing header, SQLite sidecar or `blobs/` files, and replaces headers via a temporary file and rename. Use the returned tag, not a hash of the request or the constant format `version`.

Event append is transactional. Retrying an ID with identical nonce and ciphertext bytes returns the original sequence. Re-encrypting even the same plaintext with a new nonce under that ID causes `409` and rolls back the batch. Preserve the original encrypted rows for exact retries.

### Blobs

| Method and path | Request and success | Constraints and conflicts |
| --- | --- | --- |
| `PUT /api/v1/blobs/{id}/chunks/{index}` | Raw encrypted record, 28–2,097,180 bytes → `204` | Decimal unsigned 32-bit index. Out-of-order writes and overwrites are allowed while uploading. Ready or deleted ID: `409`. |
| `POST /api/v1/blobs/{id}/commit` | `{"enc_size":2097209,"chunks":2}` → `204` | At most 4,096 bytes JSON. `1 <= chunks <= 2^32`; `(chunks-1)*E+28 <= enc_size <= chunks*E`. Unknown ID: `404`; missing, extra or incorrectly sized records, deleted ID or conflicting ready size: `409`. Same-size ready retry: `204`. |
| `GET /api/v1/blobs/{id}` | `200 application/octet-stream` or `206` for a satisfiable byte range | Ranges address **ciphertext**. Only `ready` blobs are visible; otherwise `404`. Invalid or unsatisfiable ranges may return `416`. |
| `POST /api/v1/blobs/purge` | `{"blob_ids":["<id>","<id>"]}` → `204` | Web-only (`403` for Bearer). At most 1 MiB JSON and 500 IDs per request (`[]` allowed). Marks even unknown IDs deleted, clears upload receipts and removes complete and partial files. Repeatable; deleted IDs cannot be reused. |

The server stores device records, encrypted events, blob state and upload receipts in SQLite (`vault.db`, WAL mode; tables `devices`, `events`, `blobs`, `blob_chunks`). It writes each record at `index * E` in `blobs/{id}.part`. Commit checks receipts, not just file length, truncates any stale suffix and renames the file to `blobs/{id}` before marking it `ready`. Startup scans `blobs/` files present on disk to reconcile interrupted renames and unlink tombstoned files without scanning already-unlinked historical `deleted` rows. The server checks lengths and state, **not** GCM tags or event references.

Clients commit the original and any generated thumbnail **before** publishing `FILE_CREATE`. Web uploads use up to three concurrent transfer slots per batch. Failure between requests can leave partial or unreferenced blobs. When `VAULT_PART_TTL` is configured (minimum `1m`; optionally previewed with `VAULT_PART_DRY_RUN=true`), the server periodically prunes abandoned `uploading` `.part` state and orphan `.part` files older than the TTL while preserving active in-flight chunk writes and promoting interrupted renames; `ready` blobs are never expired automatically.

### Devices

| Method and path | Request and success | Constraints and conflicts |
| --- | --- | --- |
| `GET /api/v1/devices` | `200 {"devices":[...]}` | Web-only (`403` for Bearer). Returns `device_id`, `label`, `created_at`, `revoked_at`, `expires_at` and `status` (`pending`, `active`, `expired`, `revoked`) without token hashes or secrets. |
| `POST /api/v1/devices` | `{"label":"Phone"}` → `201 {"device_id":"dev_<32 hex>","device_token":"<64 hex>","expires_at":<unix_ms>}` | Web-only. At most 4,096 bytes JSON. Trimmed label must be 1–128 UTF-8 bytes. Creates a 10-minute pending invitation stored as `SHA-256("november-pending:" \|\| token)` so pre-upgrade servers cannot accept pending invites. The plaintext invite token is returned only at creation. |
| `GET /api/v1/devices/me` | `200 {"device_id":"...","status":"pending"\|"active"}` | Device-only (`403` for Web). Allows verifying `device_id` matches the QR and current invitation/active status. |
| `POST /api/v1/devices/activate` | `{}` → `200 {"device_id":"...","device_token":"<64 hex>"}` | Pending invite only (`403` for Web or active devices; `400` for JSON `null`). Atomically rotates to a fresh 32-byte active token (`SHA-256(token)`), clears `expires_at` and invalidates the invitation token (`401`). |
| `DELETE /api/v1/devices/{id}` | `204` marks the device revoked | Web may revoke any known device; an active or unexpired pending device may revoke only itself. Unknown ID: `404`; another device's ID with Bearer auth: `403`; stale pending token after losing an activation race: `401`. A revoked token cannot authenticate again. |

Revoking a token does not erase local data, invalidate an already copied MK or change the password.

## Pairing and client behavior

### Android pairing (mode 1)

1. In an unlocked Web session, enter a label and the explicit LAN/VPN origin (validated to match Android's allowed origin rules before requesting an invite). The browser creates a pending device via `POST /api/v1/devices`. It constructs the QR **locally** from the response, the origin and the raw MK; the QR itself is not sent to the API.
2. The QR is flat JSON, not a URL or an encrypted invitation. Use exactly these five fields, literal ASCII values, no extra fields or trailing data, and at most 2,048 characters. Placeholders below indicate encodings, not valid credentials.

   ```json
   {
     "v": 1,
     "lan_url": "https://10.0.0.10",
     "device_id": "dev_<32 lowercase hex characters>",
     "device_token": "<64 lowercase hex characters>",
     "mk_b64": "<32 raw MK bytes, standard Base64>"
   }
   ```

3. Scan privately. The browser clears the displayed QR after up to two minutes (capped by `expires_at`) or when dismissed, while the server enforces a 10-minute expiration window on the pending invitation. Revoke abandoned invitations immediately from the Web device list if needed. A captured QR discloses the MK; revocation stops API access but cannot undo key disclosure.
4. Android validates the supplied origin or a manually entered override. Use HTTPS with a literal RFC 1918 IPv4 address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), a CGNAT IPv4 address (`100.64.0.0/10`, such as Tailscale), or a multi-label ASCII DNS hostname whose resolved addresses are filtered on every connection (`LanDns`) strictly to RFC 1918 or CGNAT IPv4 addresses, with an optional port from 1 to 65535 and a trusted certificate. Do not include userinfo, path beyond `/`, query or fragment. The [default Android network policy](../android/app/src/main/res/xml/network_security_config.xml) disallows HTTP. A private build can permit HTTP only for an explicitly allowed RFC 1918 host on port 8480; HTTP exposes the Bearer token. The Go listener is plain HTTP, so HTTPS requires TLS termination. Android disables HTTP proxies and redirect following.
5. Android sends the pending invite token to `GET /api/v1/devices/me` (confirming `device_id` matches the QR and `status == "pending"`), then `GET /api/v1/events?since=0&limit=1`. If the vault already contains an event, Android decrypts and authenticates it with the QR's MK before accepting the pairing. If the vault is empty, no cryptographic proof exists yet and Android displays an explicit empty-vault confirmation notice.
6. Set up the local unlock factors and authenticate with Android. Android exchanges the pending invite for a permanent active token via `POST /api/v1/devices/activate`, then persists the encrypted pairing record under Android Keystore (rolling back via asynchronous self-revocation if persistence fails or the attempt is canceled). The app then loads the journal, pulls the log and starts mirroring referenced blobs. Pairing success alone does not mean all files are available offline.

### Local protection and mirroring

- Android uses a pattern of 4–9 distinct points numbered 1–9, plus separate normal and panic PINs of 6–12 decimal digits each. PBKDF2-HMAC-SHA-256 over `pattern:PIN`, with 600,000 iterations and a random 16-byte salt, yields a 32-byte AES-GCM key wrapping the MK. A separate salt and the same derivation over `:panicPIN` produce a verifier.
- The pairing record includes the wrapped MK, salts, panic verifier, retry counter, origin, ID and active token. It is encrypted under an authentication-required Android Keystore AES-256-GCM key with a 60-second authorization window. This is distinct from the vault inactivity timeout. The app requires a secure system lock; hardware backing is not guaranteed on every device. A process-wide coordinator (`VaultSessions`) allows at most one active unlocked session and serializes credential/journal writes.
- After system authentication, the panic PIN is checked independently of the pattern. Before attempting inner MK unwrap, Android durably increments and reads back the retry counter (failing closed without wiping if persistence fails). The panic PIN or the fifth consecutive failed inner MK unwrap triggers best-effort deletion of the Keystore entry, pairing record, event journal and local blobs, plus an asynchronous attempt to revoke **this device only**. A successful normal unlock resets the counter. A canceled system prompt is not a failed MK unwrap. Explicit unpairing locks the active owner, serializes local wipe, and attempts self-revocation even if local deletion encountered an error; network failure leaves the token active until revoked from Web. Neither action purges the server vault.
- The activity sets `FLAG_SECURE` and locks on screen-off, ordinary activity stop (excluding temporary system media/file pickers) or inactivity. Locking explicitly stops and clears active Media3 `ExoPlayer` instances as well as closing chunk readers and network calls. The default inactivity timeout is 15 minutes on both clients. The Web client also locks manually and clears session state on page exit; hiding a tab alone is not an immediate lock.
- Android stores encrypted event segments and extensionless encrypted blobs in app-private, no-backup storage. It attempts to mirror all surviving files, including trashed files, and their thumbnails. Missing records can be fetched from the LAN; newly saved records are authenticated before persistence. An existing original with the expected length can be skipped during sync and checked on read. A completed sync is not a full integrity audit or a backup.
- Offline access is limited to local data. Android can replay the journal and read mirrored media without the server, even after token revocation. Changes and imports require server access; there is no offline write queue. Imports use the Android Photo Picker (for photos and videos) or system document picker (for other files) and leave provider originals untouched. Export writes plaintext.

### Web playback and synchronization

Web requires a secure context (HTTPS or localhost). Unlock enforces a session-inactivity-scoped attempt deadline, uses `log.load()` (separating initial replay from `blobs/purge`), and clears MK and log state on failure or cancellation. Web pulls on focus and about once a minute while visible. Web video uses the same-origin Service Worker route `/sw-stream/{id}?session={uuid}`; this is **not** a Go API endpoint. The worker accepts video `GET`/`HEAD` requests from the owning window and supports one plaintext byte range, including suffix or open-ended ranges. It maps that range to encrypted API requests, bounds streamed chunk bodies even when `Content-Length` is omitted and requests the derived blob key from the active page over a per-request channel, never the MK. It returns `200` or `206` for valid requests, `416` for an invalid range and `403` for a denied session. Closing the session stops outstanding reads. Playback depends on browser codecs and Service Worker support. Image previews and fallback downloads may buffer the whole file in memory.

## Protocol v2 backlog

The following architectural changes require incompatible cryptographic envelope, log format or pairing protocol revisions and are intentionally deferred from v1:

- **Pairing mode 2 (PAKE / ephemeral key exchange):** Replace raw `mk_b64` in the QR payload with an ephemeral authenticated key exchange (e.g., SPAKE2 or X25519 + short confirmation code) so capturing the QR alone does not reveal the master key.
- **Log compaction and metadata pruning:** Support encrypted state checkpoints and bounded history compaction so `NODE_PURGE` can scrub historical filenames and metadata without breaking offline sync.
- **Master key rotation and recovery key kit:** Introduce versioned key epochs and an independent recovery key rather than re-wrapping the same MK on password change.
- **Event envelope AAD, protocol clock skew and NFC passwords:** Bind `event_id` and protocol version in event AEAD AAD, define deterministic clock-skew handling across clients, and normalize passwords to Unicode NFC in the KDF without invalidating v1 vaults.

## Checking an implementation

Use [web/spec-vectors.json](../web/spec-vectors.json) as the single canonical fixture. Do not copy it into platform-specific tests. All fixed keys, salts and nonces are public and for deterministic tests only.

1. Derive the KEK from `password` and `header.kdf`; compare with `kek_hex`. Open `header.wrap` and compare the raw MK to decoded `mk_b64`. With the fixture's fixed nonce, re-encryption must reproduce its ciphertext and tag.
2. Derive the log key and compare with `log.key_hex`. Encrypt the exact UTF-8 bytes of the **string** `log.plaintext_utf8` using `log.nonce_b64`, without parsing and reserializing it. Compare the result with `log.ciphertext_b64` and verify decryption. This is one `NODE_RESTORE` event, not a complete event stream.
3. Derive the blob key from `blob.id` and compare with `blob.key_hex`. Build the AAD from the binary ID, `blob.index` (`0x01020304`) and `blob.last` (`true`); compare with `blob.aad_hex`. Decode `blob.chunk_b64`, use its first 12 bytes as the test nonce, and encrypt decoded `blob.plaintext_b64`. Compare the complete 65-byte record and verify decryption. This is one 37-byte final chunk at a nonzero index, not a complete blob.

With dependencies installed, run the focused checks from the indicated directories:

```sh
# From web/ with Node.js >= 24.7 (native Argon2 support)
npm test -- tests/vectors.test.mjs tests/crypto.test.ts

# From android/ with the Android build toolchain
./gradlew :app:testDebugUnitTest --tests '*CryptoTest'
# Windows: .\gradlew.bat :app:testDebugUnitTest --tests '*CryptoTest'
```

The [Node reference test](../web/tests/vectors.test.mjs) imports the [independent generator](../web/tests/generate-vectors.mjs) and compares all fields without rewriting the fixture. Running the generator directly **overwrites** the canonical JSON; do not regenerate it to make a failing implementation pass. The [Web crypto tests](../web/tests/crypto.test.ts) consume the published boxes and chunk using client code. Android's [CryptoTest](../android/app/src/test/java/org/novembervault/app/CryptoTest.kt) reads the same file via the [Gradle test configuration](../android/app/build.gradle); its Argon2 implementation is a test dependency, not the production Android unlock flow. Go stores the envelopes and records without performing these cryptographic checks.

The fixture does **not** contain negative cases, full or empty chunks, multi-chunk files, HTTP examples, event merge histories, pairing or device-local storage vectors. Separate Web and Kotlin tests exercise tampering, invalid inputs, full-chunk final-flag binding and empty final chunks. Passing the fixture alone says nothing about pagination, concurrency, purge recovery, proxy configuration, Android Keystore behavior, real-device mirroring or browser playback. Those require separate protocol, integration and device checks.
