# Self-host November

One Go process serves one vault, including the Web app, at the root of a dedicated origin. Run **one writer per data directory** on a local filesystem with SQLite locking, atomic rename and durable writes. Do not serve the repository, the data directory or an environment file as static content.

**Upgrading?** Back up first. Keep your existing `VAULT_DATA_DIR`, `VAULT_WEB_DIST`, listener and Cloudflare values explicit. The native data default is now `/var/lib/vault/data`; there is no automatic move. If you expected an existing vault and see the creation screen, stop and check the mount and paths. Do not create another header. Existing paired clients still authenticate with the same Bearer credentials. Keep their private network route available.

## Docker Compose

From a fresh checkout with Docker Engine and Compose v2, for a **local-only trial**:

```sh
cp .env.example .env
printf '\nAUTH_MODE=none\n' >> .env
docker compose up -d --build
```

Visit <http://localhost:8480>. Use a long, unique password and keep an independent recovery copy of it. There is no password reset. To run on a remote host, do not publish plain HTTP to your LAN or the Internet. Configure an authenticated HTTPS origin first, or access the loopback listener through a private local port forward. Service Workers and Web Crypto need HTTPS or localhost, not an HTTP LAN IP.

Check `docker compose ps`, `docker compose logs --tail=30 vault` and `curl -fsS http://127.0.0.1:8480/healthz`. The health check only confirms liveness. `GET /api/v1/health` checks SQLite. Both are public at the Go layer and reveal no vault contents.

- Compose builds locally. To use a published image instead, replace `build: .` with `image: ghcr.io/<owner>/<repository>:<version-tag>` in a private deployment copy. Use the lowercase repository path and pin a release tag or digest. No `latest` tag is required.
- The container runs as UID/GID **10001:10001**, with a read-only root, a temporary `/tmp`, no capabilities and a named volume at `/data`. For a bind mount, provision an empty directory owned by that UID/GID with mode `0700`. Do not mount anything over individual files or subdirectories of `/data`.
- The image listens on `0.0.0.0:8480` **inside the container**. Compose publishes only `127.0.0.1:8480` on the host. Keep unrelated containers off this network. If the proxy is another container, remove `ports`, connect it to a dedicated network with the vault and use `vault:8480` as upstream. Do not expose the origin directly.
- Compose reads `.env` for the four edge settings only. Paths and bind address are fixed inside the image. Shell variables take precedence over `.env`; check for stale overrides. After editing, use `docker compose up -d --force-recreate`, not just `restart`. To update a source build after backup, use `docker compose up -d --build`. Keep the Compose project name stable so the same volume is attached. **Never use `docker compose down -v` for an upgrade.**

## Native Linux and systemd

Download the matching `vault-server-linux-amd64` or `vault-server-linux-arm64`, `web-dist.tar.gz` and `SHA256SUMS` from **one** release. Check both files with `sha256sum --check --ignore-missing SHA256SUMS` and verify their provenance; a checksum from the same source is not a signature. The tarball contains the contents of `dist` at its root. For a foreground trial, follow the [quick start](../README.md#native-linux).

Alternatively, from the source root with Go 1.26+ and Node 24.7+:

```sh
(cd web && npm ci && npm run build)
(cd server && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o ../vault-server .)
tar -czf web-dist.tar.gz -C web/dist .
```

For a fresh installation on a systemd host, run from the repository root with the assets alongside the templates. Substitute the correct binary below (`vault-server` for the source build). Skip user creation if the dedicated user and group already exist.

```sh
sudo useradd --system --user-group --home-dir /var/lib/vault --shell /usr/sbin/nologin vault
sudo install -d -o vault -g vault -m 0700 /var/lib/vault/data
sudo install -d -m 0755 /opt/vault/web/dist /etc/vault
sudo install -m 0755 vault-server-linux-amd64 /opt/vault/vault-server
sudo tar --no-same-owner -xzf web-dist.tar.gz -C /opt/vault/web/dist
sudo install -m 0600 .env.example /etc/vault/vault.env
sudoedit /etc/vault/vault.env
sudo install -m 0644 deploy/vault.service.example /etc/systemd/system/vault.service
sudo systemctl daemon-reload
sudo systemctl enable --now vault.service
sudo systemctl status vault.service
```

In the editor choose one edge mode below. Keep the sample loopback binding behind a same-host proxy. Only the data directory should be writable by `vault`. If you change it, update `ReadWritePaths` and `RequiresMountsFor` in the unit too. The service cannot read home directories. Apply environment changes with `sudo systemctl restart vault`; reload systemd first after unit changes. To upgrade, stop the service after backup and replace the binary and complete static tree together, not the environment or data.

The executable reads **process environment variables**, not a dotenv file. Native defaults without the template:

| Variable | Default / use |
| --- | --- |
| `VAULT_DATA_DIR` | `/var/lib/vault/data`; pin this on upgrades. |
| `VAULT_WEB_DIST` | `web/dist` relative to the working directory; static build only. |
| `VAULT_LISTEN_ADDR` | IPv4 HTTP; `127.0.0.1:8480` for `none` and `trusted_proxy`, otherwise `0.0.0.0:8480` for compatibility. |
| `TMPDIR` | Optional OS temporary directory, not persistent vault storage. |
| `AUTH_MODE` | Unset with both Cloudflare settings selects `cloudflare`; absent credentials never select `none`. |
| `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD` | Cloudflare team domain and application audience, not an API token. |
| `AUTH_PROXY_HEADER` | Dedicated identity header, required to enable Web access in `trusted_proxy`. |

## Edge authentication

Edge access is separate from decrypting the vault. There is **one** vault, not one per identity. Anyone granted Web access can administer devices, replace the header or purge files without the password. Limit the policy to the intended owner. `Authorization` always takes precedence: an invalid, duplicate or revoked device credential returns `401`, never Web privileges. A valid device cannot register another or revoke a different one, but it can write data. Do not add Basic authentication headers upstream.

Unknown modes, partial Cloudflare configuration in Cloudflare mode and invalid proxy header names prevent startup. Missing both Cloudflare settings in Cloudflare mode, an unconfigured service or a missing trusted header setting leaves only paired clients and health checks working; protected Web requests return `401`. The old development bypass no longer grants access. Set only the variables for your chosen mode.

### Cloudflare Access

```dotenv
AUTH_MODE=cloudflare
CF_ACCESS_TEAM_DOMAIN=your-team.cloudflareaccess.com
CF_ACCESS_AUD=replace-with-your-application-aud-tag
```

1. Create a self-hosted Access application covering the **entire** HTTPS host (for example `vault.example.com`), including `/`, `/assets/*`, `/sw.js` and `/api/*`. Restrict the policy to your identity. Route a Tunnel to `http://127.0.0.1:8480` when using a same-host connector. Block direct public ingress.
2. Use the team's Access domain and the application's **AUD tag**, not the public hostname, client ID or API secret. The server checks `Cf-Access-Jwt-Assertion`, RS256, issuer, audience and expiration. Allow outbound HTTPS to the team domain for `/cdn-cgi/access/certs` and keep the clock synchronized. Existing deployments can leave `AUTH_MODE` unset with both values present.
3. Add a Cloudflare **Cache Rule** matching `http.host eq "vault.example.com"` with **Cache eligibility → Bypass cache**. Ensure no later rule overrides it. Purge any previously cached responses. Disable script injection and content rewriting. A stale header, Service Worker or `Range` response can break unlock, upgrades or seek.
4. After login verify `/` and `/sw.js` return the actual app and JavaScript, not login HTML. A new vault returns `404` with `ETag: "0"` for `/api/v1/header`; an existing one returns `200`. Check upload, seek (`206`) and lock/reopen using disposable data. Do not create public Access bypass rules for Android.

### Trusted proxy: Caddy, Nginx and SSO

```dotenv
AUTH_MODE=trusted_proxy
AUTH_PROXY_HEADER=Remote-User
```

**Never expose the Go port directly.** The server does not verify a proxy signature or source IP. It trusts a single nonblank, comma-free identity value. The proxy must strip caller-provided identity, authenticate and authorize the user, then **overwrite** the header on every request, including static files. A forwarding header such as a client IP is not proof of identity. A VPN alone does not generate an authenticated header.

Example Caddy route for a configured Authelia service on the same host. Keep the order inside `route`; configure the Authelia session domain and redirect portal separately.

```caddyfile
vault.example.com {
    route {
        request_header -Remote-User
        forward_auth 127.0.0.1:9091 {
            uri /api/authz/forward-auth
            copy_headers Remote-User
        }
        reverse_proxy 127.0.0.1:8480
    }
}
```

Equivalent Nginx location snippets **inside a TLS server** with `auth_request` support. This example returns `401`/`403` when not logged in; configure the sign-in portal separately. Adapt the auth endpoint and response header to your provider (for example Authentik).

```nginx
location = /_auth {
    internal;
    proxy_pass http://127.0.0.1:9091/api/authz/auth-request;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Remote-User "";
    proxy_set_header X-Original-URL $scheme://$host$request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-For $remote_addr;
}
location / {
    auth_request /_auth;
    auth_request_set $vault_user $upstream_http_remote_user;
    proxy_set_header Remote-User $vault_user;
    proxy_set_header Host $host;
    proxy_cache off;
    proxy_buffering off;
    client_max_body_size 8m;
    proxy_pass http://127.0.0.1:8480;
}
```

Keep `Range`, `Content-Range`, `Authorization`, `ETag` and `If-Match` intact. Avoid compression or transformation of encrypted responses. Permit 8 MiB JSON requests and chunks of 2 MiB + 28 bytes. Before exposing the site, verify an unauthenticated browser with a forged `Remote-User` cannot reach it, and an authorized session can fetch the worker and seek through a video.

### Private LAN or VPN only

`AUTH_MODE=none` explicitly disables edge authentication. Expect `WARN: running without edge authentication; bind to localhost or private VPN only`. Every reachable client without an Authorization header is effectively a Web administrator. Use only trusted loopback or a tightly restricted WireGuard/Tailscale network with firewall and peer ACLs. Prefer an authenticated proxy. Never configure this mode as a workaround for a broken SSO policy.

## Android LAN access

The Android app accepts **HTTPS** origins pointing to a literal RFC 1918 IPv4 address (such as `https://192.168.1.10`), a CGNAT IPv4 address (`100.64.0.0/10`, such as Tailscale), or an internal multi-label DNS hostname (such as `https://vault.lan` or `https://box.tailnet.ts.net`), optionally with a port. On every DNS lookup, Android filters resolved addresses strictly to RFC 1918 or CGNAT IPv4; public IPs, loopback, IPv6, paths, queries and userinfo are rejected. The browser and phone can use different origins pointing to the same Go service.

1. Reserve a LAN/VPN IP or internal hostname. Terminate TLS on a LAN-only proxy with a certificate matching that IP SAN or hostname, issued by a CA trusted by the app. Go itself speaks HTTP. A user-installed CA is not automatically trusted by modern Android apps. For a private build, you can add your public CA certificate to `res/raw` and reference it in a host-specific `domain-config` with `trust-anchors`. Never bundle its private key or disable verification.
2. The app sends `Authorization: Bearer …` and does not follow SSO redirects. A separate LAN-only proxy can forward `/api/v1/` with that header unchanged, strip all Web identity headers (including `Cf-Access-Jwt-Assertion` and your configured proxy header), and deny non-Bearer requests. Leave token validation to Go. Restrict network access even on the LAN. Do not expose the raw `trusted_proxy` listener to phones.
3. In the unlocked Web app select **Parear Android**, enter a nonsensitive label and this private origin, then scan the QR. Pending invitations expire automatically after 10 minutes on the server (the two-minute on-screen timer hides the QR earlier) and swap to a rotated active token upon completion. Use the Web device list (`Parear Android`) to check status (`Ativo`, `Pendente`, `Expirado`, `Revogado`) and revoke any device or abandoned invite with one click. Wait for mirroring to complete before going offline.

**Private development exception:** HTTP discloses a long-lived device token and allows traffic manipulation. Prefer TLS. If an isolated setup absolutely requires HTTP, make a private build with the following sibling of `base-config` in [the Android network policy](../android/app/src/main/res/xml/network_security_config.xml), substituting only your own private IP. Leave the global deny in place. Rebuild, use `http://192.168.1.10:8480` and keep the change out of Git. Only port 8480 is permitted by the client for cleartext. This does not make an HTTP LAN origin suitable for the Web app.

```xml
<domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="false">192.168.1.10</domain>
</domain-config>
```

## Maintenance and storage safety

- **Stale partial upload cleanup:** Set `VAULT_PART_TTL` (for example `168h`, minimum `1m`) to periodically remove abandoned `uploading` `.part` files and orphan `.part` uploads older than the TTL while preserving active chunk transfers and promoting interrupted commits. Test first with `VAULT_PART_DRY_RUN=true` so the server logs candidate counts without deleting anything. Committed `ready` blobs are never auto-expired by the server.
- **Incomplete restore guard:** On startup, the server refuses to create a fresh `vault.db` if `vault.header`, SQLite sidecars (`-wal`/`-shm`/`-journal`) or `blobs/` entries already exist, and `GET`/`PUT /api/v1/header` returns `409` if `vault.header` is missing alongside an occupied catalog.

## Backup and restore

Stop the writer, then copy **the entire data directory together**: `vault.header`, `vault.db`, any `-wal` and `-shm` files, `blobs/` including partial uploads, and any other files. Do not copy a live SQLite database alone. Protect backups and configuration separately; a header enables offline password guesses. Store independent, versioned off-host copies. An Android mirror is not a complete server backup.

Example for Compose from the original project directory, using a new archive name each time:

```sh
umask 077
docker compose stop vault
docker compose run --rm --no-deps -T --entrypoint tar vault -C /data -cf - . > vault-backup.tar
tar -tf vault-backup.tar
docker compose start vault
```

Check every command's exit status. For a restore drill use a **new project name and empty volume** on an isolated machine with the same Compose configuration and a free loopback port. Build the image first. Use only a trusted archive. Do not merge two snapshots or run two writers against one volume.

```sh
docker compose -p vault-restore build vault
docker compose -p vault-restore run --rm --no-deps -T --entrypoint tar vault -C /data -xf - < vault-backup.tar
docker compose -p vault-restore up -d
```

For native installs, stop the service, archive the complete directory with permissions, and restore into a **fresh** directory owned by the service account before starting it. In either case, check health, unlock with the password valid at the snapshot date, inspect the latest expected events, and read several files across chunk boundaries. Review device revocations: restoring older state can reactivate old tokens. Keep clients disconnected until the restore is verified; the protocol does not detect rollback or reconcile a server restored behind a client's cursor.
