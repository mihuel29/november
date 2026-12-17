# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS server
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download && go mod verify
COPY server/*.go ./
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/vault-server .

FROM alpine:3.23 AS runtime
RUN addgroup -S -g 10001 vault && adduser -S -D -H -u 10001 -G vault vault \
    && mkdir /data && chown vault:vault /data && chmod 0700 /data \
    && test -s /etc/ssl/certs/ca-certificates.crt
WORKDIR /app
COPY --from=server /out/vault-server /app/vault-server
COPY --from=web /src/web/dist/ /app/web/dist/
ENV VAULT_DATA_DIR=/data VAULT_WEB_DIST=/app/web/dist VAULT_LISTEN_ADDR=0.0.0.0:8480
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8480
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["wget", "-q", "-T", "3", "-O", "/dev/null", "http://127.0.0.1:8480/healthz"]
ENTRYPOINT ["/app/vault-server"]
