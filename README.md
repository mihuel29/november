![November — A self-hosted, end-to-end encrypted vault.](docs/assets/november.png)

<p align="center">
  <a href="https://github.com/mihuel29/november/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/mihuel29/november/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="docs/SPEC.md"><img alt="Open protocol v1" src="https://img.shields.io/badge/protocol-v1-65e2bf?labelColor=192731"></a>
  <a href="android/README.md"><img alt="Android 8 and up" src="https://img.shields.io/badge/Android-8%2B-65e2bf?labelColor=192731"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-65e2bf?labelColor=192731"></a>
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="docs/SELF_HOSTING.md">Self-hosting</a> ·
  <a href="docs/SPEC.md">Protocol</a> ·
  <a href="web/spec-vectors.json">Test vectors</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a>
</p>

**November** keeps your photos, videos and documents on a server you control. Your browser encrypts files before upload. Jump to the middle of a video without downloading the whole thing, or open a synced file on Android with no connection.

![November Web displaying six sample illustrations next to the Android pattern and PIN unlock screen](docs/assets/clients.png)

<p align="center"><sub>Web gallery and Android unlock screen · Sample data · Both interfaces are currently in Portuguese.</sub></p>

| Run your own vault | Build a compatible client |
| --- | --- |
| One Go process serves the Web app and API. SQLite and encrypted files live in one data directory. No separate database or media server required. | The [v1 specification](docs/SPEC.md) covers encryption, pairing, HTTP ranges and event replay. Web and Android test against the [same bytes](web/spec-vectors.json). |

## Quick start

### Docker Compose

Clone the repository, then run the three setup commands from inside it:

```sh
git clone https://github.com/mihuel29/november.git && cd november
```

On a trusted machine with Docker Compose v2, for a fresh local installation only:

```sh
cp .env.example .env
printf '\nAUTH_MODE=none\n' >> .env
docker compose up -d --build
```

Open <http://localhost:8480>, set a strong master password and store it safely. There is no password reset. The named volume persists across container replacement. Do **not** use `down -v` to upgrade.

> [!WARNING]
> `AUTH_MODE=none` grants anonymous administration. Compose publishes the port on **loopback only**. Anyone who can reach the listener can change or delete encrypted data. Do not forward the port. For remote use, configure [HTTPS and edge authentication](docs/SELF_HOSTING.md#edge-authentication) first.

### Native Linux

[Build from source](docs/SELF_HOSTING.md#native-linux-and-systemd) with Go and Node.js. If using a [tagged release](https://github.com/mihuel29/november/releases), download the server for your CPU, `web-dist.tar.gz` and `SHA256SUMS` from the same release.

<details>
<summary>Run prebuilt binaries on Linux</summary>

In a fresh directory on Linux x86-64:

```sh
sha256sum --check --ignore-missing SHA256SUMS
mkdir -p web/dist data
tar -xzf web-dist.tar.gz -C web/dist
chmod +x vault-server-linux-amd64
AUTH_MODE=none VAULT_LISTEN_ADDR=127.0.0.1:8480 VAULT_DATA_DIR="$PWD/data" ./vault-server-linux-amd64
```

Check that **both** downloads report `OK` before extracting or running them. Substitute `arm64` on ARM64. For a persistent installation, see [native service setup](docs/SELF_HOSTING.md#native-linux-and-systemd).

</details>

### Android

1. [Build the app](android/README.md) or install a signed release APK on Android 8+ with a secure screen lock. Debug APKs are for testing only.
2. Set up a [private HTTPS endpoint](docs/SELF_HOSTING.md#android-lan-access) reachable by the phone. The stock app expects a private IPv4 address and a trusted certificate for that IP.
3. In the unlocked Web app select **Parear Android**, enter the device label and LAN origin, then scan the QR privately. Keep the device ID for revocation. The QR contains the **raw master key**; never save or share a screenshot.

## Architecture in 30 seconds

```mermaid
flowchart TD
  W["Web · unwrapped keys in RAM"] -->|Mode 1 QR pairing| A["Android · unwrapped keys in RAM"]
  W --> B["Service Worker · HTTP Range seek"]
  A --> M["Media3 · VaultChunkDataSource"]
  M <--> D["Encrypted offline mirror"]
  B <--> C["Independent 2 MiB AES-256-GCM chunks"]
  M <--> C
  C <--> S["Go API · SQLite and encrypted blobs"]
  classDef client fill:#102d2c,stroke:#65e2bf,color:#eafbf6
  classDef storage fill:#172635,stroke:#82b6de,color:#eff7ff
  class W,A client
  class S,D storage
```

**How seek works.** Each chunk authenticates its position and final flag. The player can fetch just the encrypted ranges it needs and verify each chunk before playing it. The browser gives its worker the requested blob key, never the master key.

**How clients agree.** Clients derive log and blob keys using HKDF-SHA256. The server orders encrypted events; clients reconstruct the folder tree. For an iOS, desktop or CLI implementation, start with the [byte-level checklist](docs/SPEC.md#checking-an-implementation), then test [replay and conflict handling](docs/SPEC.md#synchronization-and-deterministic-replay).

## Security and threat model

| Visible to the server | Not sent to the API by honest clients |
| --- | --- |
| Salt, KDF parameters, wrapped master key, encrypted log and blobs | Password, unwrapped master key, log and blob keys |
| Event order and timing, IDs, sizes, access patterns | File contents, names, MIME types, hierarchy and thumbnails in plaintext |
| Device labels, token hashes and credentials presented during authentication | Local unlock pattern, PINs and biometric data |

Web avoids persistent vault storage and plaintext disk caches. Android stores an **encrypted** mirror and a wrapped key, disables media disk caching, uses `FLAG_SECURE`, and gates access with Android Keystore, biometrics or device credentials, plus a pattern and PIN. Locking releases session state; neither client can guarantee physical erasure from RAM, OS storage or exports.

Encryption protects stored content, not availability, rollback, weak passwords, compromised devices or malicious JavaScript served by a compromised origin. Use HTTPS, restrict access and keep independent backups. **November uses standard primitives (Argon2id, HKDF-SHA256, AES-256-GCM) but has not undergone an independent cryptographic audit.** See [security policy](SECURITY.md).

## Contributing

See [Contributing](CONTRIBUTING.md) for local checks and interoperability tests. Report vulnerabilities [privately](SECURITY.md). November is available under the [MIT license](LICENSE).
