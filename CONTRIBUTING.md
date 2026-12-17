# Contributing to November

Start with the [v1 specification](docs/SPEC.md). A change that reads only newly created vaults is not backwards compatible. Use disposable data, never a personal vault, real QR, production credentials or deployment addresses. Report vulnerabilities [privately](SECURITY.md).

## Repository map

| Directory | Responsibility |
| --- | --- |
| [server](server/) | Go HTTP API, Web assets, edge and device authentication, SQLite, chunk storage and crash recovery |
| [web](web/) | TypeScript, React, Web Crypto, Argon2id WASM, classic Service Worker and canonical test vectors |
| [android](android/) | Kotlin, Compose, Media3, Android Keystore and encrypted offline mirror |
| [docs](docs/) | Protocol and operator guides |
| [deploy](deploy/) | Native systemd template; Docker and Compose live at the repository root |

## Local checks

Run each block from the repository root. Install Go 1.26+, Node.js 24.7+ with npm, a JDK 17 or 21, and Android SDK platform 35 with Build Tools 35.0.0. Set `JAVA_HOME` and `ANDROID_HOME`. On Unix, use `chmod +x android/gradlew` if needed. On Windows use the batch wrapper `gradlew.bat` and `npm.cmd`.

```sh
cd server
go mod verify
go test ./...
go vet ./...
go test -race ./...  # requires cgo and a supported C toolchain
CGO_ENABLED=0 go build -trimpath -o vault-server .
```

```sh
cd web
npm ci
npm run typecheck
npm test
npm run build
npm run check:sw
npm run integration  # requires Go; runs the test skipped in the unit suite
npm run browser      # optional: also requires Microsoft Edge
```

The last two commands each compile a temporary server, require free loopback port 8480 and use a new data directory. They do not accept a remote vault. `GO_BIN` may point to a local Go executable. The browser smoke test uses synthetic media and writes ignored screenshots. A standalone `vite build` omits the worker.

```sh
cd android
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

Robolectric downloads an Android 14 test runtime on first use. JVM tests are not physical-device coverage: also check camera pairing, lock, biometric prompts, mirroring, playback and revocation on a disposable device when touching those paths.

## Implementing a client or changing protocol code

1. Consume [web/spec-vectors.json](web/spec-vectors.json) directly. Follow the [byte-by-byte checklist](docs/SPEC.md#checking-an-implementation). Fixed keys and nonces exist **only** for tests. Do not regenerate the fixture to resolve a failure.
2. Run `npm test -- tests/vectors.test.mjs tests/crypto.test.ts` from `web/` and `./gradlew :app:testDebugUnitTest --tests '*CryptoTest'` from `android/`. The independent Node reference, Web code and Kotlin tests must agree. Verify the canonical JSON has no unexpected diff.
3. Also test tampering, empty and exact-stride files, multi-chunk seek, replay in different arrival orders, retries after disconnects, conflicts, revocation and purge. Exercise both directions with existing clients and an isolated Go server. Passing one fixture does not prove full interoperability.
4. Discuss wire, event, schema and trust-boundary changes before implementation. Document version negotiation and migration, including old-client behavior, instead of silently changing v1. Include a regression test, test commands and compatibility impact in your PR. Keep generated artifacts, credentials and real data out of patches and logs.

## Releases for maintainers

Pushes and pull requests run [CI](.github/workflows/ci.yml). A `v*` tag invokes [release automation](.github/workflows/release.yml), including the same checks, builds Linux amd64/arm64 binaries, Web assets and an APK, computes SHA-256 checksums and publishes to GitHub Releases and GHCR. Protect tag creation and review workflows before enabling writes. The release needs `contents: write` and `packages: write`; verify package visibility separately.

Configure **all** of `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` as Actions secrets for a signed release. Back up the signing key securely outside the repository. Without any of them the release is marked pre-release and contains a debug-signed APK, not a production upgrade. Partial configuration fails intentionally. Increment the Android version code and name for releases; keep the application ID and signing identity stable.
