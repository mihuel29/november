# November server

One Go process serves a single vault and the static Web build. The server stores an opaque password envelope, encrypted events and blobs, plus device and upload metadata. It does not hold the vault decryption key. Use one process per data directory.

From this directory with Go 1.26+:

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o vault-server .
```

For a local trial, build the Web client first. Use a fresh directory and explicit loopback binding:

```sh
AUTH_MODE=none VAULT_LISTEN_ADDR=127.0.0.1:8480 VAULT_DATA_DIR="$PWD/data" VAULT_WEB_DIST=../web/dist ./vault-server
```

Never expose this trial to untrusted clients. See [deployment and authentication](../docs/SELF_HOSTING.md), [HTTP API](../docs/SPEC.md#http-api) and [testing](../CONTRIBUTING.md#local-checks). The two public probes are `/healthz` (liveness) and `/api/v1/health` (SQLite). Neither verifies credentials.
